// Package firmware downloads the signed espcrypt firmware releases, checks
// them, and flashes boards; shared by the app and the command line.
package firmware

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"espcrypt/internal/espcrypt"
	"espcrypt/internal/vault"
)

const Repo = "espcrypt/firmware"

const signingKey = "f7e7305c8a6c183a6c964dcbf19de709212fa02e5b38bb04558983baa01f4e56"

const (
	Vault    = "espcrypt lite"
	Passkey  = "passkey" // legacy standalone firmware identifier
	VaultKey = "espcrypt"
)

// DisplayName is the name of a firmware as users see it.
func DisplayName(fw string) string {
	switch fw {
	case VaultKey, "vaultkey":
		return "espcrypt"
	case Passkey:
		return "legacy passkey"
	default:
		return "espcrypt lite"
	}
}

type Release struct {
	Firmware string `json:"firmware"`
	Chip     string `json:"chip"`
	Version  string `json:"version"`
	Built    string `json:"built"`
	Size     int    `json:"size"`
	Release  string `json:"release"`
	OTA      bool   `json:"ota"`
	// Bootable is false for images the ESP-IDF bootloader would refuse
	// (no app descriptor); the app never installs those.
	Bootable bool `json:"bootable"`
}

var fwState struct {
	sync.Mutex
	dir     string
	release string
	checked time.Time
	failed  bool
	lastErr error
}

func cacheDir() string { return filepath.Join(vault.ConfigDir(), "firmware") }

func chipFileName(chip string) string {
	return strings.ToLower(strings.ReplaceAll(strings.TrimSpace(chip), "-", ""))
}

func Dir() (dir, release string, err error) {
	if d := os.Getenv("ESPCRYPT_FIRMWARE_DIR"); d != "" {
		return d, "local", nil
	}
	fwState.Lock()
	defer fwState.Unlock()
	// A successful check is reused for 30 minutes; after a failed one (offline,
	// GitHub API rate limit) the next call tries again after 2 minutes instead
	// of serving an older cached release for half an hour.
	wait := 30 * time.Minute
	if fwState.failed {
		wait = 2 * time.Minute
	}
	if fwState.dir != "" && time.Since(fwState.checked) < wait {
		return fwState.dir, fwState.release, nil
	}
	fwState.checked = time.Now()
	d, tag, derr := downloadLatestFirmware()
	if derr != nil {
		// The REST API allows 60 unauthenticated requests per hour per IP;
		// the release download links on github.com have no such limit.
		if d2, tag2, err2 := downloadLatestFirmwareWithoutAPI(); err2 == nil {
			d, tag, derr = d2, tag2, nil
		} else {
			derr = fmt.Errorf("%v; without the API: %v", derr, err2)
		}
	}
	if derr == nil {
		fwState.dir, fwState.release, fwState.failed = d, tag, false
		return fwState.dir, fwState.release, nil
	}
	fwState.failed = true
	fwState.lastErr = derr
	if fwState.dir == "" {
		if d, tag := newestCachedFirmware(); d != "" {
			fwState.dir, fwState.release = d, tag
		} else {
			return "", "", fmt.Errorf("could not download the firmware from github.com/%s: %w", Repo, derr)
		}
	}
	return fwState.dir, fwState.release, nil
}

// downloadLatestFirmwareWithoutAPI finds the latest tag through the
// github.com/<repo>/releases/latest redirect and fetches SHA256SUMS and the
// images it lists from the release download URLs.
func downloadLatestFirmwareWithoutAPI() (string, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, "HEAD", "https://github.com/"+Repo+"/releases/latest", nil)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("User-Agent", "espcrypt-app")
	resp, err := client.Do(req)
	if err != nil {
		return "", "", err
	}
	resp.Body.Close()
	loc := resp.Header.Get("Location")
	i := strings.LastIndex(loc, "/tag/")
	if i < 0 {
		return "", "", fmt.Errorf("unexpected redirect %q (%s)", loc, resp.Status)
	}
	tag := loc[i+len("/tag/"):]
	if !regexp.MustCompile(`^v[0-9]+(\.[0-9]+)*$`).MatchString(tag) {
		return "", "", fmt.Errorf("unexpected release tag %q", tag)
	}
	dir := filepath.Join(cacheDir(), tag)
	if _, err := os.Stat(filepath.Join(dir, "SHA256SUMS")); err == nil {
		return dir, tag, nil
	}
	base := "https://github.com/" + Repo + "/releases/download/" + tag + "/"
	sums, err := fetchURL(ctx, base+"SHA256SUMS")
	if err != nil {
		return "", "", err
	}
	want := parseSums(sums)
	if len(want) == 0 {
		return "", "", errors.New("SHA256SUMS is empty")
	}
	urls := map[string]string{"SHA256SUMS": base + "SHA256SUMS"}
	for name := range want {
		urls[name] = base + name
	}
	return storeRelease(ctx, dir, tag, sums, want, func(name string) ([]byte, error) { return fetchURL(ctx, urls[name]) })
}

func fetchURL(ctx context.Context, url string) ([]byte, error) {
	r, err := githubGet(ctx, url)
	if err != nil {
		return nil, err
	}
	defer r.Body.Close()
	return io.ReadAll(io.LimitReader(r.Body, 16<<20))
}

// storeRelease verifies every image (SHA256SUMS and signature) and moves the
// complete release into the cache only when all of them pass.
func storeRelease(ctx context.Context, dir, tag string, sums []byte, want map[string]string, fetch func(string) ([]byte, error)) (string, string, error) {
	tmp, err := os.MkdirTemp(cacheEnsure(), ".download-")
	if err != nil {
		return "", "", err
	}
	defer os.RemoveAll(tmp)
	for name, sum := range want {
		b, err := fetch(name)
		if err != nil {
			return "", "", err
		}
		if got := sha256.Sum256(b); hex.EncodeToString(got[:]) != sum {
			return "", "", fmt.Errorf("%s does not match SHA256SUMS", name)
		}
		if err := CheckSignature(name, b); err != nil {
			return "", "", err
		}
		if err := os.WriteFile(filepath.Join(tmp, name), b, 0o644); err != nil {
			return "", "", err
		}
	}
	if err := os.WriteFile(filepath.Join(tmp, "SHA256SUMS"), sums, 0o644); err != nil {
		return "", "", err
	}
	_ = os.RemoveAll(dir)
	if err := os.Rename(tmp, dir); err != nil {
		return "", "", err
	}
	return dir, tag, nil
}

func newestCachedFirmware() (string, string) {
	entries, _ := os.ReadDir(cacheDir())
	var tags []string
	for _, e := range entries {
		if e.IsDir() && strings.HasPrefix(e.Name(), "v") {
			if _, err := os.Stat(filepath.Join(cacheDir(), e.Name(), "SHA256SUMS")); err == nil {
				tags = append(tags, e.Name())
			}
		}
	}
	if len(tags) == 0 {
		return "", ""
	}
	sort.Slice(tags, func(i, j int) bool { return Newer(tags[i], tags[j]) })
	return filepath.Join(cacheDir(), tags[0]), tags[0]
}

func githubGet(ctx context.Context, url string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "espcrypt-app")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("%s: %s", url, resp.Status)
	}
	return resp, nil
}

func downloadLatestFirmware() (string, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	resp, err := githubGet(ctx, "https://api.github.com/repos/"+Repo+"/releases/latest")
	if err != nil {
		return "", "", err
	}
	var rel ghRelease
	err = json.NewDecoder(resp.Body).Decode(&rel)
	resp.Body.Close()
	if err != nil {
		return "", "", err
	}
	if !regexp.MustCompile(`^v[0-9]+(\.[0-9]+)*$`).MatchString(rel.Tag) {
		return "", "", fmt.Errorf("unexpected release tag %q", rel.Tag)
	}
	tag := rel.Tag
	dir := filepath.Join(cacheDir(), tag)
	if _, err := os.Stat(filepath.Join(dir, "SHA256SUMS")); err == nil {
		return dir, tag, nil
	}
	urls := map[string]string{}
	prefix := "https://github.com/" + Repo + "/releases/download/"
	for _, as := range rel.Assets {
		if strings.HasPrefix(as.URL, prefix) && (as.Name == "SHA256SUMS" || strings.HasSuffix(as.Name, ".bin")) && filepath.Base(as.Name) == as.Name {
			urls[as.Name] = as.URL
		}
	}
	if urls["SHA256SUMS"] == "" {
		return "", "", errors.New("the release has no SHA256SUMS")
	}
	sums, err := fetchURL(ctx, urls["SHA256SUMS"])
	if err != nil {
		return "", "", err
	}
	want := parseSums(sums)
	if len(want) == 0 {
		return "", "", errors.New("SHA256SUMS is empty")
	}
	for name := range want {
		if urls[name] == "" {
			return "", "", fmt.Errorf("the release lacks %s", name)
		}
	}
	return storeRelease(ctx, dir, tag, sums, want, func(name string) ([]byte, error) { return fetchURL(ctx, urls[name]) })
}

func cacheEnsure() string {
	_ = os.MkdirAll(cacheDir(), 0o755)
	return cacheDir()
}

func parseSums(b []byte) map[string]string {
	out := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 2 && len(f[0]) == 64 {
			name := strings.TrimPrefix(f[1], "*")
			if filepath.Base(name) == name && strings.HasSuffix(name, ".bin") {
				out[name] = strings.ToLower(f[0])
			}
		}
	}
	return out
}

func reverse(b []byte) []byte {
	r := make([]byte, len(b))
	for i := range b {
		r[len(b)-1-i] = b[i]
	}
	return r
}

func verifySignature(img []byte) error {
	for off := 0x1000; off+1216 <= len(img); off += 0x1000 {
		b := img[off:]
		if b[0] != 0xE7 || b[1] != 0x02 {
			continue
		}
		digest := sha256.Sum256(img[:off])
		if appOff := FactoryAppOffset(img); !bytes.Equal(digest[:], b[4:36]) && off > appOff {
			digest = sha256.Sum256(img[appOff:off])
		}
		if !bytes.Equal(digest[:], b[4:36]) {
			continue
		}
		n := new(big.Int).SetBytes(reverse(b[36:420]))
		if k := sha256.Sum256(n.Bytes()); hex.EncodeToString(k[:]) != signingKey {
			return errors.New("the firmware is signed with an unknown key")
		}
		pub := &rsa.PublicKey{N: n, E: int(binary.LittleEndian.Uint32(b[420:424]))}
		if err := rsa.VerifyPSS(pub, crypto.SHA256, digest[:], reverse(b[812:1196]), &rsa.PSSOptions{SaltLength: 32}); err != nil {
			return errors.New("the firmware signature is not valid")
		}
		return nil
	}
	return errors.New("the firmware is not signed")
}

func CheckSignature(name string, b []byte) error {
	if err := verifySignature(b); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

func Image(chip, firmware, kind string) ([]byte, bool) {
	dir, _, err := Dir()
	if err != nil {
		return nil, false
	}
	asset := firmware
	if firmware == Vault {
		asset = "espcrypt-lite"
	} else if firmware == VaultKey {
		asset = "espcrypt"
	}
	name := chipFileName(chip) + "-" + asset + "-" + kind + ".bin"
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil || len(b) == 0 || CheckSignature(name, b) != nil {
		return nil, false
	}
	return b, true
}

// SecureBootChips maps the chips that have a secure boot bootloader in the
// releases to the chip id in the header of their images.
var SecureBootChips = map[string]byte{"ESP32-S3": 9, "ESP32-C3": 5}

// SecureBootloader is the secure boot bootloader for chip of the latest
// release, checked against SHA256SUMS and the release signing key.
func SecureBootloader(chip string) ([]byte, string, error) {
	chipID, ok := SecureBootChips[chip]
	if !ok {
		return nil, "", fmt.Errorf("there is no secure boot for the %s here", chip)
	}
	dir, release, err := Dir()
	if err != nil {
		return nil, "", err
	}
	name := chipFileName(chip) + "-secure-bootloader.bin"
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return nil, "", fmt.Errorf("release %s has no secure boot bootloader for the %s", release, chip)
	}
	if err := CheckSignature(name, b); err != nil {
		return nil, "", err
	}
	if len(b) < 0x2000 || len(b) > 0x8000 || len(b)%0x1000 != 0 || b[0] != 0xE9 || b[12] != chipID || b[13] != 0 {
		return nil, "", fmt.Errorf("the secure boot bootloader in the release is not an %s bootloader", chip)
	}
	return b, release, nil
}

// HasAppDescriptor reports whether an app image starts its first segment with
// the ESP-IDF app descriptor (magic 0xABCD5432). The ESP-IDF bootloader refuses
// apps without it, so such an image would leave the board in its bootloader;
// espcrypt lite v0.1.13 for ESP32-C3/C6 was released like that.
func HasAppDescriptor(app []byte) bool {
	const descOff = 24 + 8
	return len(app) >= descOff+4 && binary.LittleEndian.Uint32(app[descOff:]) == 0xABCD5432
}

// chipKeyMarker is in every firmware that knows data sealed with the chip
// (0.1.52 on). A board with such data refuses an update without it. The
// ESP32-C3 has its own: older C3 firmware carries the first one, but cannot
// use a chip key.
var (
	chipKeyMarker   = []byte("espcrypt:chip-key-v1:ok!")
	chipKeyMarkerC3 = []byte("espcrypt:chip-key-c3:ok!")
)

// ErrTooOldForSealed is the app's own copy of the board's refusal, given
// before anything is sent.
var ErrTooOldForSealed = errors.New("this firmware is too old for this espvault: its data is sealed with its chip, and older firmware cannot read it. Install the newest version")

// ErrTooOldForItems: the board keeps its items one by one.
var ErrTooOldForItems = errors.New("this firmware is too old for this espvault: it could not open the keys and keyfiles on it. Install the newest version")

// ErrTooOldForLayout: older firmware does not know where this board keeps
// most of its data.
var ErrTooOldForLayout = errors.New("this firmware is too old for this espvault: it does not know its storage. Install the newest version")

var layoutMarker = []byte("espcrypt:one-slot:v1:ok!")

var itemStoreMarker = []byte("espcrypt:item-store:ok!!")

// Reads is nil when this firmware can open what is on the board.
func Reads(st espcrypt.DeviceStatus, app []byte) error {
	if st.Sealed() && !KnowsChipKey(app) {
		return ErrTooOldForSealed
	}
	if st.ItemStore && st.Initialized && !bytes.Contains(app, itemStoreMarker) {
		return ErrTooOldForItems
	}
	if (st.RecoveryUpdates || st.Recovery) && !bytes.Contains(app, layoutMarker) {
		return ErrTooOldForLayout
	}
	return nil
}

// KnowsChipKey reports firmware that reads data sealed with the chip.
func KnowsChipKey(app []byte) bool {
	if len(app) > 13 && app[12] == SecureBootChips["ESP32-C3"] && app[13] == 0 {
		return bytes.Contains(app, chipKeyMarkerC3)
	}
	return bytes.Contains(app, chipKeyMarker)
}

// FactoryBootable is HasAppDescriptor for the app inside a merged factory image.
func FactoryBootable(img []byte) bool {
	off := FactoryAppOffset(img)
	return len(img) > off && HasAppDescriptor(img[off:])
}

func NotBootableError(what string) error {
	return fmt.Errorf("%s has no ESP-IDF app descriptor, so the bootloader would refuse to start it and the board would stay in its bootloader. It was not installed; use a fixed firmware release", what)
}

func AppDescription(app []byte) (version, built string) {
	const descOff = 24 + 8
	if len(app) < descOff+112 || binary.LittleEndian.Uint32(app[descOff:]) != 0xABCD5432 {
		return "", ""
	}
	field := func(from, to int) string {
		return string(bytes.TrimRight(app[descOff+from:descOff+to], "\x00"))
	}
	return field(16, 48), strings.TrimSpace(field(96, 112) + " " + field(80, 96))
}

const defaultAppOffset = 0x80000

func FactoryAppOffset(img []byte) int {
	for off := 0x8000; off+32 <= len(img) && off < 0x9000; off += 32 {
		e := img[off : off+32]
		if e[0] != 0xAA || e[1] != 0x50 {
			break
		}
		if e[2] == 0x00 && e[3] == 0x10 {
			return int(binary.LittleEndian.Uint32(e[4:8]))
		}
	}
	return defaultAppOffset
}

type ghRelease struct {
	Tag     string `json:"tag_name"`
	Body    string `json:"body"`
	HTMLURL string `json:"html_url"`
	Draft   bool   `json:"draft"`
	Pre     bool   `json:"prerelease"`
	Assets  []struct {
		Name string `json:"name"`
		URL  string `json:"browser_download_url"`
		Size int64  `json:"size"`
	} `json:"assets"`
}

// Newer reports whether version a is newer than b (v1.2.3 or 1.2.3).
func Newer(a, b string) bool {
	pa, pb := strings.Split(strings.TrimPrefix(a, "v"), "."), strings.Split(strings.TrimPrefix(b, "v"), ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if x != y {
			return x > y
		}
	}
	return false
}

// LastError is why the last check for a newer release failed, if it did.
func LastError() error {
	fwState.Lock()
	defer fwState.Unlock()
	if fwState.failed {
		return fwState.lastErr
	}
	return nil
}

// List is every firmware in the latest release (or the newest cached one).
func List() ([]Release, error) {
	_, release, err := Dir()
	if err != nil {
		return nil, err
	}
	var out []Release
	for _, fw := range []string{Vault, VaultKey} {
		for _, chip := range []string{"ESP32-C3", "ESP32-C6", "ESP32-S3"} {
			factory, ok := Image(chip, fw, "factory")
			if !ok {
				continue
			}
			ota, hasOTA := Image(chip, fw, "ota")
			bf := Release{Firmware: fw, Chip: chip, Size: len(factory), Release: release, OTA: hasOTA,
				Bootable: FactoryBootable(factory) && (!hasOTA || HasAppDescriptor(ota))}
			if appOff := FactoryAppOffset(factory); len(factory) > appOff {
				bf.Version, bf.Built = AppDescription(factory[appOff:])
			}
			out = append(out, bf)
		}
	}
	return out, nil
}
