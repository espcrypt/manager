package vmachine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type Distro struct {
	ID     string   `json:"id"`
	Name   string   `json:"name"`
	Note   string   `json:"note"`
	Arches []string `json:"arches"`
	Auto   bool     `json:"auto"`
}

var Distros = []Distro{
	{ID: "ubuntu", Name: "Ubuntu 24.04 LTS", Note: "Friendly and popular", Arches: []string{"x86_64", "aarch64"}, Auto: true},
	{ID: "debian", Name: "Debian", Note: "Rock solid", Arches: []string{"x86_64", "aarch64"}, Auto: true},
	{ID: "fedora", Name: "Fedora Workstation", Note: "Latest software", Arches: []string{"x86_64", "aarch64"}},
	{ID: "mint", Name: "Linux Mint", Note: "Easy, like Windows", Arches: []string{"x86_64"}},
	{ID: "arch", Name: "Arch Linux", Note: "For experts", Arches: []string{"x86_64"}},
	{ID: "opensuse", Name: "openSUSE Tumbleweed", Note: "Rolling release", Arches: []string{"x86_64", "aarch64"}},
	{ID: "kali", Name: "Kali Linux", Note: "Security testing", Arches: []string{"x86_64", "aarch64"}},
	{ID: "alpine", Name: "Alpine Linux", Note: "Tiny and fast", Arches: []string{"x86_64", "aarch64"}},
}

type Source struct {
	URL   string `json:"url"`
	File  string `json:"file"`
	SHA   string `json:"sha256"`
	Cloud bool   `json:"cloud"`
}

var client = &http.Client{Timeout: 30 * time.Second}

func fetchText(ctx context.Context, url string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("%s: %s", url, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return string(b), err
}

func numericKey(s string) []int {
	var out []int
	for _, part := range regexp.MustCompile(`\d+`).FindAllString(s, -1) {
		n, _ := strconv.Atoi(part)
		out = append(out, n)
	}
	return out
}

func newest(matches []string) string {
	sort.Slice(matches, func(i, j int) bool {
		a, b := numericKey(matches[i]), numericKey(matches[j])
		for k := 0; k < len(a) && k < len(b); k++ {
			if a[k] != b[k] {
				return a[k] > b[k]
			}
		}
		return len(a) > len(b)
	})
	if len(matches) == 0 {
		return ""
	}
	return matches[0]
}

func find(ctx context.Context, dir, pattern string) (string, error) {
	page, err := fetchText(ctx, dir)
	if err != nil {
		return "", err
	}
	re := regexp.MustCompile(pattern)
	seen := map[string]bool{}
	var matches []string
	for _, m := range re.FindAllString(page, -1) {
		if !seen[m] {
			seen[m] = true
			matches = append(matches, m)
		}
	}
	best := newest(matches)
	if best == "" {
		return "", fmt.Errorf("no download found at %s", dir)
	}
	return best, nil
}

func checksum(ctx context.Context, sums, file string) string {
	text, err := fetchText(ctx, sums)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.TrimPrefix(fields[len(fields)-1], "*") == file && len(fields[0]) == 64 {
			return strings.ToLower(fields[0])
		}
	}
	return ""
}

func suffixArch(arch, x, a string) string {
	if arch == "aarch64" {
		return a
	}
	return x
}

func Resolve(ctx context.Context, distro, arch string, cloud bool) (Source, error) {
	switch distro {
	case "ubuntu":
		if cloud {
			a := suffixArch(arch, "amd64", "arm64")
			file := "noble-server-cloudimg-" + a + ".img"
			base := "https://cloud-images.ubuntu.com/noble/current/"
			return Source{URL: base + file, File: file, SHA: checksum(ctx, base+"SHA256SUMS", file), Cloud: true}, nil
		}
		if arch == "aarch64" {
			base := "https://cdimage.ubuntu.com/releases/24.04/release/"
			file, err := find(ctx, base, `ubuntu-24\.04(\.\d+)?-live-server-arm64\.iso`)
			if err != nil {
				return Source{}, err
			}
			return Source{URL: base + file, File: file, SHA: checksum(ctx, base+"SHA256SUMS", file)}, nil
		}
		base := "https://releases.ubuntu.com/24.04/"
		file, err := find(ctx, base, `ubuntu-24\.04(\.\d+)?-desktop-amd64\.iso`)
		if err != nil {
			return Source{}, err
		}
		return Source{URL: base + file, File: file, SHA: checksum(ctx, base+"SHA256SUMS", file)}, nil
	case "debian":
		a := suffixArch(arch, "amd64", "arm64")
		if cloud {
			// Not "genericcloud": its kernel has no screen, USB or sound.
			file := "debian-12-generic-" + a + ".qcow2"
			base := "https://cloud.debian.org/images/cloud/bookworm/latest/"
			return Source{URL: base + file, File: file, SHA: "", Cloud: true}, nil
		}
		base := "https://cdimage.debian.org/debian-cd/current/" + a + "/iso-cd/"
		file, err := find(ctx, base, `debian-\d+\.\d+\.\d+-`+a+`-netinst\.iso`)
		if err != nil {
			return Source{}, err
		}
		return Source{URL: base + file, File: file, SHA: checksum(ctx, base+"SHA256SUMS", file)}, nil
	case "fedora":
		top := "https://dl.fedoraproject.org/pub/fedora/linux/releases/"
		page, err := fetchText(ctx, top)
		if err != nil {
			return Source{}, err
		}
		var versions []string
		for _, m := range regexp.MustCompile(`href="(\d{2})/"`).FindAllStringSubmatch(page, -1) {
			versions = append(versions, m[1])
		}
		version := newest(versions)
		if version == "" {
			return Source{}, errors.New("no Fedora release found")
		}
		if arch == "aarch64" {
			base := top + version + "/Workstation/aarch64/iso/"
			file, err := find(ctx, base, `Fedora-Workstation-Live-(osb-)?`+version+`[^"<>]*aarch64[^"<>]*\.iso|Fedora-Workstation-Live-aarch64-`+version+`[^"<>]*\.iso`)
			if err != nil {
				return Source{}, err
			}
			return Source{URL: base + file, File: file}, nil
		}
		base := top + version + "/Workstation/x86_64/iso/"
		file, err := find(ctx, base, `Fedora-Workstation-Live[^"<>]*x86_64[^"<>]*\.iso`)
		if err != nil {
			return Source{}, err
		}
		return Source{URL: base + file, File: file}, nil
	case "mint":
		top := "https://mirrors.edge.kernel.org/linuxmint/stable/"
		page, err := fetchText(ctx, top)
		if err != nil {
			return Source{}, err
		}
		var versions []string
		for _, m := range regexp.MustCompile(`href="(\d+(?:\.\d+)?)/"`).FindAllStringSubmatch(page, -1) {
			versions = append(versions, m[1])
		}
		version := newest(versions)
		if version == "" {
			return Source{}, errors.New("no Linux Mint release found")
		}
		file := "linuxmint-" + version + "-cinnamon-64bit.iso"
		return Source{URL: top + version + "/" + file, File: file, SHA: checksum(ctx, top+version+"/sha256sum.txt", file)}, nil
	case "arch":
		base := "https://geo.mirror.pkgbuild.com/iso/latest/"
		file, err := find(ctx, base, `archlinux-\d{4}\.\d{2}\.\d{2}-x86_64\.iso`)
		if err != nil {
			return Source{}, err
		}
		return Source{URL: base + file, File: file, SHA: checksum(ctx, base+"sha256sums.txt", file)}, nil
	case "opensuse":
		file := "openSUSE-Tumbleweed-DVD-" + arch + "-Current.iso"
		if arch == "aarch64" {
			return Source{URL: "https://download.opensuse.org/ports/aarch64/tumbleweed/iso/" + file, File: file}, nil
		}
		return Source{URL: "https://download.opensuse.org/tumbleweed/iso/" + file, File: file}, nil
	case "kali":
		a := suffixArch(arch, "amd64", "arm64")
		base := "https://cdimage.kali.org/current/"
		file, err := find(ctx, base, `kali-linux-\d{4}\.\d+-installer-`+a+`\.iso`)
		if err != nil {
			return Source{}, err
		}
		return Source{URL: base + file, File: file, SHA: checksum(ctx, base+"SHA256SUMS", file)}, nil
	case "alpine":
		a := arch
		base := "https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/" + a + "/"
		file, err := find(ctx, base, `alpine-virt-\d+\.\d+\.\d+-`+a+`\.iso`)
		if err != nil {
			return Source{}, err
		}
		return Source{URL: base + file, File: file, SHA: checksum(ctx, base+file+".sha256", file)}, nil
	}
	return Source{}, errors.New("unknown distribution")
}
