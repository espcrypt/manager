package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"espcrypt/internal/espcrypt"
	"espcrypt/internal/vault"
)

// wifiHost is set by --host: the board to use over Wi-Fi, as an IPv4 address,
// its mDNS name (espcrypt-<id>.local) or its ID (or the end of it).
var wifiHost string

// boardSel is set by --board: which board a command is about.
var boardSel string

// assumeYes is set by --yes: erase or replace without typing the word.
var assumeYes bool

// usbBusy is set when boards were on USB but the app holds their ports.
var usbBusy bool

// extra holds the boards reached over Wi-Fi, closed when the command ends.
var extra []*board

// cliStore is the command line's own file next to the app's settings: the
// pairings made with `espcrypt pair` and the last address of each board.
// The app rewrites settings.json from memory, so the CLI keeps its own.
type cliStore struct {
	Pairings map[string]pairing `json:"pairings"`
	Hosts    map[string]string  `json:"hosts"`
}

func cliStorePath() string { return filepath.Join(vault.ConfigDir(), "cli.json") }

func loadCLIStore() *cliStore {
	s := &cliStore{}
	if b, err := os.ReadFile(cliStorePath()); err == nil {
		_ = json.Unmarshal(b, s)
	}
	if s.Pairings == nil {
		s.Pairings = map[string]pairing{}
	}
	if s.Hosts == nil {
		s.Hosts = map[string]string{}
	}
	return s
}

func (s *cliStore) save() error {
	if err := os.MkdirAll(filepath.Dir(cliStorePath()), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(cliStorePath(), b, 0o600)
}

func rememberHost(id, host string) {
	if host == "" {
		return
	}
	s := loadCLIStore()
	if s.Hosts[strings.ToUpper(id)] == host {
		return
	}
	s.Hosts[strings.ToUpper(id)] = host
	_ = s.save()
}

type knownPairing struct {
	pairing
	from string
}

// knownPairings: the app's pairings on this computer, then the CLI's own on
// top, each with the last address it answered at.
func knownPairings() map[string]knownPairing {
	out := map[string]knownPairing{}
	if b, err := os.ReadFile(settingsPath()); err == nil {
		var raw struct {
			Wireless map[string]pairing `json:"wireless"`
		}
		_ = json.Unmarshal(b, &raw)
		for k, p := range raw.Wireless {
			if p.KeyID != "" && p.Key != "" {
				out[strings.ToUpper(k)] = knownPairing{p, "app"}
			}
		}
	}
	s := loadCLIStore()
	for k, p := range s.Pairings {
		out[strings.ToUpper(k)] = knownPairing{p, "cli"}
	}
	for k, ip := range s.Hosts {
		if p, ok := out[strings.ToUpper(k)]; ok && ip != "" {
			p.LastIP = ip
			out[strings.ToUpper(k)] = p
		}
	}
	return out
}

func onUSB(bs []*board, id string) bool {
	for _, b := range bs {
		if strings.EqualFold(b.st.DeviceID, id) {
			return true
		}
	}
	return false
}

func matches(id, sel string) bool {
	return sel == "" || strings.HasSuffix(strings.ToUpper(id), strings.ToUpper(sel))
}

func dialWiFi(p pairing, host string, names ...string) (*board, error) {
	b, err := connectWiFi(p, host, names...)
	if err == nil {
		extra = append(extra, b)
	}
	return b, err
}

// connectWiFi reaches a paired board over Wi-Fi; the caller closes it.
func connectWiFi(p pairing, host string, names ...string) (*board, error) {
	d := &espcrypt.Device{Link: &espcrypt.WiFiDialer{Pairing: p.Pairing, Host: host}}
	st, err := d.Status()
	if err != nil {
		d.Close()
		if errors.Is(err, espcrypt.ErrUnknownClient) || errors.Is(err, espcrypt.ErrBadHandshake) {
			return nil, fmt.Errorf("%s no longer accepts this computer's pairing: run `espcrypt pair` with it on USB", p.DeviceID)
		}
		return nil, err
	}
	addr := d.Link.Address()
	rememberHost(p.DeviceID, addr)
	label := "Wi-Fi " + addr
	if len(names) > 0 && names[0] != "" {
		label += " (" + names[0] + ")"
	}
	return &board{port: label, dev: d, st: st}, nil
}

// wirelessBoards reaches the paired boards that are not on USB. With --host
// only the board at that address; otherwise the ones that answer the
// network-wide discovery, or at their last address.
func wirelessBoards(usb []*board, sel string) ([]*board, error) {
	pairs := knownPairings()
	if wifiHost != "" {
		wb, err := findHost(wifiHost)
		if err != nil {
			return nil, err
		}
		p, ok := pairs[strings.ToUpper(wb.ID)]
		if !ok {
			return nil, fmt.Errorf("%s at %s is not paired with this computer: run `espcrypt pair` with it on USB", wb.ID, wb.IP)
		}
		b, err := dialWiFi(p.pairing, wb.IP, wb.Host)
		if err != nil {
			return nil, err
		}
		return []*board{b}, nil
	}
	var want []knownPairing
	for id, p := range pairs {
		if !onUSB(usb, id) && matches(id, sel) {
			want = append(want, p)
		}
	}
	if len(want) == 0 {
		return nil, nil
	}
	found := map[string]espcrypt.WiFiBoard{}
	if list, err := espcrypt.DiscoverWiFi(1500 * time.Millisecond); err == nil {
		for _, wb := range list {
			found[strings.ToUpper(wb.ID)] = wb
		}
	}
	var out []*board
	var lastErr error
	for _, p := range want {
		wb, ok := found[strings.ToUpper(p.DeviceID)]
		host := wb.IP
		if !ok {
			if p.LastIP == "" {
				continue
			}
			host = p.LastIP
		}
		b, err := dialWiFi(p.pairing, host, wb.Host)
		if err != nil {
			lastErr = err
			continue
		}
		out = append(out, b)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].st.DeviceID < out[j].st.DeviceID })
	if len(out) == 0 && lastErr != nil && sel != "" {
		return nil, lastErr
	}
	return out, nil
}

// findHost turns --host into one board on the network: an IPv4 address or a
// name (espcrypt-<id>.local; the .local may be left off) is asked directly,
// anything else is matched against the IDs the boards announce.
func findHost(h string) (espcrypt.WiFiBoard, error) {
	lower := strings.ToLower(h)
	if strings.HasPrefix(lower, "espcrypt-") && !strings.Contains(lower, ".") {
		h += ".local"
	}
	if net.ParseIP(h) != nil || strings.Contains(h, ".") {
		return espcrypt.ProbeWiFi(h, 2*time.Second)
	}
	list, _ := espcrypt.DiscoverWiFi(1500 * time.Millisecond)
	var hits []espcrypt.WiFiBoard
	for _, wb := range list {
		if matches(wb.ID, h) {
			hits = append(hits, wb)
		}
	}
	switch len(hits) {
	case 1:
		return hits[0], nil
	case 0:
		return espcrypt.WiFiBoard{}, fmt.Errorf("no board %q answers on this network (espcrypt scan lists them)", h)
	}
	ids := make([]string, len(hits))
	for i, wb := range hits {
		ids[i] = wb.ID
	}
	return espcrypt.WiFiBoard{}, fmt.Errorf("%q matches %d boards: give more of the ID (%s)", h, len(hits), strings.Join(ids, ", "))
}

// scanCmd lists every board on the network, paired or not.
func scanCmd() error {
	list, err := espcrypt.DiscoverWiFi(2 * time.Second)
	if err != nil && len(list) == 0 {
		return err
	}
	if len(list) == 0 {
		fmt.Println("No board answers on this network. Is Wi-Fi on for the board, and is this computer on the same network?")
		return nil
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	pairs := knownPairings()
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "BOARD\tNAME\tCHIP\tADDRESS\tHOST NAME\tPAIRED")
	for _, wb := range list {
		host := wb.Host
		if host == "" {
			host = "- (update the firmware)"
		}
		paired := "no"
		if _, ok := pairs[strings.ToUpper(wb.ID)]; ok {
			paired = "yes"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", wb.ID, wb.Name, wb.Chip, wb.IP, host, paired)
	}
	return w.Flush()
}

// pick finds the board for a command: on USB first, then over Wi-Fi with a
// saved pairing.
func pick(bs []*board, sel string) (*board, error) {
	if sel == "" {
		sel = boardSel
	}
	if wifiHost == "" {
		b, err := pickFrom(bs, sel)
		if err == nil || (len(bs) > 0 && sel == "") {
			return b, err
		}
	}
	ws, werr := wirelessBoards(bs, sel)
	if werr != nil {
		return nil, werr
	}
	if wifiHost != "" {
		return ws[0], nil
	}
	switch {
	case len(ws) == 1:
		return ws[0], nil
	case len(ws) > 1:
		return nil, fmt.Errorf("%d boards answer over Wi-Fi: name one (%s)", len(ws), serials(ws))
	case sel != "" && len(bs) > 0:
		return nil, fmt.Errorf("no board %q on USB (%s) or over Wi-Fi", sel, serials(bs))
	case usbBusy:
		return nil, errors.New("the boards on USB are in use by the app, and no paired board answers over Wi-Fi: close the app, or use --host")
	case len(knownPairings()) == 0:
		return nil, errors.New("no espvault on USB, and this computer is not paired with one: run `espcrypt pair` with the board on USB")
	}
	return nil, errors.New("no espvault on USB, and no paired board answers over Wi-Fi (is Wi-Fi on for the board? try --host <ip>)")
}

// pickUSB is for what only works over USB: pairing and firmware updates.
func pickUSB(bs []*board, sel string) (*board, error) {
	if usbBusy && len(bs) == 0 {
		return nil, errors.New("the boards are in use by espcrypt: close the app, or do this in the app")
	}
	if sel == "" {
		sel = boardSel
	}
	return pickFrom(bs, sel)
}

func pairLabel() string {
	label := "espcrypt cli"
	if host, _ := os.Hostname(); host != "" {
		label = strings.TrimSuffix(host, ".local") + " cli"
	}
	if len(label) > 31 {
		label = label[:31]
	}
	return label
}

func pairCmd(bs []*board, sel string) error {
	b, err := pickUSB(bs, sel)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Press BOOT on %s to confirm (the LED blinks white, 30 s)...\n", b.label())
	if err := pairWith(b); err != nil {
		return err
	}
	fmt.Printf("Paired with %s as %q; saved in %s.\n", b.label(), pairLabel(), cliStorePath())
	fmt.Println("Commands now reach it over Wi-Fi when it is not on USB. `espcrypt wifi on <network>` turns Wi-Fi on for the board if it is off.")
	return nil
}

func unpairCmd(bs []*board, sel string) error {
	s := loadCLIStore()
	var ids []string
	for id := range s.Pairings {
		if matches(id, sel) {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return errors.New("no pairing made by the command line for that board (pairings made in the app are removed there)")
	}
	if len(ids) > 1 {
		return fmt.Errorf("%d pairings: name one (%s)", len(ids), strings.Join(ids, ", "))
	}
	id := ids[0]
	for _, b := range bs {
		if strings.EqualFold(b.st.DeviceID, id) {
			if err := b.dev.Command("radio_unpair", s.Pairings[id].KeyID, "", "", "", nil); err != nil && !strings.Contains(err.Error(), "unknown pairing") {
				return err
			}
		}
	}
	delete(s.Pairings, id)
	delete(s.Hosts, id)
	if err := s.save(); err != nil {
		return err
	}
	fmt.Println("Removed the pairing with", id)
	if !onUSB(bs, id) {
		fmt.Println("The board still lists it; plug it in and run `espcrypt wifi remove <computer>` to free the place.")
	}
	return nil
}

func pairedCmd() error {
	pairs := knownPairings()
	if len(pairs) == 0 {
		fmt.Println("Not paired with any board: run `espcrypt pair` with one on USB.")
		return nil
	}
	ids := make([]string, 0, len(pairs))
	for id := range pairs {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "BOARD\tNAME\tPAIRED BY\tLAST ADDRESS")
	for _, id := range ids {
		p := pairs[id]
		ip := p.LastIP
		if ip == "" {
			ip = "-"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", id, p.Name, p.from, ip)
	}
	return w.Flush()
}

// takeFlags removes the flags every command has from the arguments: --host/-H
// (ESPCRYPT_HOST works too), --board/-b and --yes/-y.
func takeFlags(args []string) []string {
	wifiHost = os.Getenv("ESPCRYPT_HOST")
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--host" || a == "-H":
			if i+1 < len(args) {
				wifiHost = args[i+1]
				i++
			}
		case strings.HasPrefix(a, "--host="):
			wifiHost = strings.TrimPrefix(a, "--host=")
		case a == "--board" || a == "-b":
			if i+1 < len(args) {
				boardSel = args[i+1]
				i++
			}
		case strings.HasPrefix(a, "--board="):
			boardSel = strings.TrimPrefix(a, "--board=")
		case a == "--yes" || a == "-y":
			assumeYes = true
		default:
			out = append(out, a)
		}
	}
	return out
}
