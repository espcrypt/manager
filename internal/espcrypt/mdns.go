package espcrypt

import (
	"errors"
	"net"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Boards on Wi-Fi answer mDNS as espcrypt-<id>.local and list themselves
// under _espcrypt._tcp.local. These queries come from an ordinary UDP port,
// so the boards answer straight back to it: no port 5353 needed here, and it
// works where the system has no mDNS resolver (Linux without Avahi).

const mdnsService = "_espcrypt._tcp.local."

var mdnsGroup = &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353}

func mdnsQuery(name string, kind dnsmessage.Type) ([]byte, error) {
	n, err := dnsmessage.NewName(name)
	if err != nil {
		return nil, err
	}
	msg := dnsmessage.Message{Questions: []dnsmessage.Question{{Name: n, Type: kind, Class: dnsmessage.ClassINET}}}
	return msg.Pack()
}

// mdnsAsk sends one query and gathers every record from the answers until
// the timeout.
func mdnsAsk(name string, kind dnsmessage.Type, timeout time.Duration, done func([]dnsmessage.Resource) bool) ([]dnsmessage.Resource, error) {
	q, err := mdnsQuery(name, kind)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if _, err := conn.WriteToUDP(q, mdnsGroup); err != nil {
		return nil, err
	}
	var all []dnsmessage.Resource
	buf := make([]byte, 2048)
	deadline := time.Now().Add(timeout)
	resent := false
	for time.Now().Before(deadline) {
		wait := deadline
		if !resent {
			wait = time.Now().Add(timeout / 3)
		}
		_ = conn.SetReadDeadline(wait)
		n, _, err := conn.ReadFromUDP(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() && !resent {
				// Multicast on Wi-Fi drops packets now and then: ask once more.
				resent = true
				_, _ = conn.WriteToUDP(q, mdnsGroup)
				continue
			}
			break
		}
		var m dnsmessage.Message
		if m.Unpack(buf[:n]) != nil || !m.Header.Response {
			continue
		}
		all = append(append(all, m.Answers...), m.Additionals...)
		if done != nil && done(all) {
			break
		}
	}
	return all, nil
}

// BrowseMDNS lists the boards that answer for _espcrypt._tcp.local.
func BrowseMDNS(timeout time.Duration) []WiFiBoard {
	rs, _ := mdnsAsk(mdnsService, dnsmessage.TypePTR, timeout, nil)
	addrs := map[string]string{}
	type srv struct {
		target string
		port   int
	}
	srvs := map[string]srv{}
	txts := map[string]map[string]string{}
	var instances []string
	for _, r := range rs {
		owner := strings.ToLower(r.Header.Name.String())
		switch b := r.Body.(type) {
		case *dnsmessage.AResource:
			addrs[owner] = net.IP(b.A[:]).String()
		case *dnsmessage.PTRResource:
			if owner == mdnsService {
				instances = append(instances, strings.ToLower(b.PTR.String()))
			}
		case *dnsmessage.SRVResource:
			srvs[owner] = srv{strings.ToLower(b.Target.String()), int(b.Port)}
		case *dnsmessage.TXTResource:
			kv := map[string]string{}
			for _, t := range b.TXT {
				if k, v, ok := strings.Cut(t, "="); ok {
					kv[k] = v
				}
			}
			txts[owner] = kv
		}
	}
	seen := map[string]bool{}
	var out []WiFiBoard
	for _, inst := range instances {
		s, ok := srvs[inst]
		ip := addrs[s.target]
		if !ok || ip == "" || seen[inst] {
			continue
		}
		seen[inst] = true
		kv := txts[inst]
		id := kv["id"]
		if id == "" {
			id = strings.ToUpper(strings.TrimSuffix(inst, "."+mdnsService))
		}
		out = append(out, WiFiBoard{
			Name: kv["name"], ID: id, Chip: kv["chip"], Port: s.port, IP: ip,
			Host: strings.TrimSuffix(s.target, "."),
		})
	}
	return out
}

// ResolveMDNS looks up name.local by asking the network directly.
func ResolveMDNS(host string, timeout time.Duration) (string, error) {
	name := strings.TrimSuffix(strings.ToLower(host), ".") + "."
	var ip string
	find := func(rs []dnsmessage.Resource) bool {
		for _, r := range rs {
			if a, ok := r.Body.(*dnsmessage.AResource); ok && strings.EqualFold(r.Header.Name.String(), name) {
				ip = net.IP(a.A[:]).String()
				return true
			}
		}
		return false
	}
	if _, err := mdnsAsk(name, dnsmessage.TypeA, timeout, find); err != nil {
		return "", err
	}
	if ip == "" {
		return "", errors.New("no answer for " + host)
	}
	return ip, nil
}

// HostName is the mDNS name a board answers to on Wi-Fi.
func HostName(deviceID string) string {
	return "espcrypt-" + strings.ToLower(deviceID) + ".local"
}
