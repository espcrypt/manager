package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

// A server can have two addresses: the one inside its own network, and the one
// that reaches it from outside. Many routers do not let a computer at home use
// the outside address, and the inside one only means this server at home: in
// another network it can be any computer. So both are tried every time, and the
// one where this server itself answers, which its host key proves, is used.

// headStart is how long the inside address has before the other one is tried.
// At home it is the faster way, also where the outside address works too.
const headStart = 600 * time.Millisecond

type Address struct {
	Host string `json:"host"`
	Port int    `json:"port"`
}

func (a Address) String() string {
	if a.Host == "" || a.Port == 22 || a.Port == 0 {
		return a.Host
	}
	return net.JoinHostPort(a.Host, strconv.Itoa(a.Port))
}

func (a Address) same(b Address) bool { return strings.EqualFold(a.Host, b.Host) && a.Port == b.Port }

// clean checks an address that somebody typed; the port may be behind it. user
// is what was before an @.
func (a *Address) clean() (user string, err error) {
	a.Host = strings.TrimSpace(a.Host)
	if u, host, ok := strings.Cut(a.Host, "@"); ok {
		user, a.Host = u, host
	}
	if strings.Count(a.Host, ":") == 1 || strings.HasPrefix(a.Host, "[") && !strings.HasSuffix(a.Host, "]") {
		if host, port, err := net.SplitHostPort(a.Host); err == nil {
			if a.Port, err = strconv.Atoi(port); err != nil {
				a.Port = -1
			}
			a.Host = host
		}
	}
	a.Host = strings.TrimSuffix(strings.TrimPrefix(a.Host, "["), "]")
	if a.Host == "" || !hostExpression.MatchString(a.Host) {
		return user, errors.New("type the address of the server: a name or an IP address")
	}
	if a.Port == 0 {
		a.Port = 22
	}
	if a.Port < 1 || a.Port > 65535 {
		return user, errors.New("the port is a number from 1 to 65535")
	}
	return user, nil
}

// inside tells whether an address looks like one that only works inside a
// network at home. It only decides in which box of the form it is shown.
func (a Address) inside() bool {
	if ip, err := netip.ParseAddr(a.Host); err == nil {
		return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()
	}
	host := strings.ToLower(strings.TrimSuffix(a.Host, "."))
	if !strings.Contains(host, ".") {
		return true
	}
	for _, end := range []string{".local", ".lan", ".home", ".internal", ".home.arpa", ".fritz.box"} {
		if strings.HasSuffix(host, end) {
			return true
		}
	}
	return false
}

func (r Record) addresses() []Address {
	out := []Address{{r.Host, r.Port}}
	if r.Outside != "" {
		out = append(out, Address{r.Outside, r.OutsidePort})
	}
	return out
}

func (r Record) has(a Address) bool {
	return slices.ContainsFunc(r.addresses(), a.same)
}

// meet gives r one more address, where it turned out to be as well. It takes
// the place of the one of its own kind.
func (r *Record) meet(a Address) {
	old := Address{r.Host, r.Port}
	switch {
	case r.has(a):
	case a.inside():
		r.Host, r.Port = a.Host, a.Port
		if r.Outside == "" && !old.inside() {
			r.Outside, r.OutsidePort = old.Host, old.Port
		}
	case r.Outside == "" && !old.inside():
		r.Host, r.Port = a.Host, a.Port
	default:
		r.Outside, r.OutsidePort = a.Host, a.Port
	}
}

// routes are the ways to t, the one inside first.
func (t Target) routes() []Target {
	first := t
	first.Outside, first.OutsidePort = "", 0
	if t.Outside == "" {
		return []Target{first}
	}
	second := first
	second.Host, second.Port = t.Outside, t.OutsidePort
	return []Target{first, second}
}

var errOtherRoute = errors.New("the other address answered first")

// dialRoutes signs in over the first address where this server answers. Only
// that one gets as far as signing in, so the espvault is asked once.
func dialRoutes(ctx context.Context, routes []Target, auth []ssh.AuthMethod) (*ssh.Client, int, error) {
	type result struct {
		route  int
		client *ssh.Client
		err    error
	}
	results := make(chan result, len(routes))
	next := make(chan struct{})
	var winner atomic.Int32 // the route that signs in, counted from 1
	ways, stops := make([]context.Context, len(routes)), make([]context.CancelFunc, len(routes))
	for i := range routes {
		ways[i], stops[i] = context.WithCancel(ctx)
		defer stops[i]()
	}
	for i, t := range routes {
		go func() {
			if i > 0 {
				select {
				case <-time.After(headStart):
				case <-next:
				case <-ways[i].Done():
				}
			}
			client, err := signIn(ways[i], t, auth, func() bool {
				if !winner.CompareAndSwap(0, int32(i)+1) {
					return false
				}
				for j, stop := range stops {
					if j != i {
						stop()
					}
				}
				return true
			})
			results <- result{i, client, err}
		}()
	}
	errs := make([]error, len(routes))
	for range routes {
		r := <-results
		if r.err == nil || winner.Load() == int32(r.route)+1 {
			return r.client, r.route, r.err
		}
		errs[r.route] = r.err
		if r.route == 0 {
			close(next)
		}
	}
	return nil, 0, explainRoutes(ctx, routes, errs)
}

// explainRoutes says why none of two addresses gave this server.
func explainRoutes(ctx context.Context, routes []Target, errs []error) error {
	if errors.Is(ctx.Err(), context.Canceled) {
		return ctx.Err()
	}
	wrong := func(i int) bool { return errors.Is(errs[i], ErrHostKey) }
	if wrong(0) && wrong(1) {
		return ErrHostKey
	}
	for _, err := range errs {
		if hasty(err) || !errors.Is(err, ErrHostKey) && !errors.Is(err, ErrOffline) && !errors.Is(err, context.DeadlineExceeded) {
			return err
		}
	}
	for i := range routes {
		if wrong(i) {
			return fmt.Errorf("%w at %s, and %s shows another host key than the one you approved", ErrOffline, routes[1-i].at(), routes[i].at())
		}
	}
	return fmt.Errorf("%w at %s or %s. Check that the server is on, and your internet connection", ErrOffline, routes[0].at(), routes[1].at())
}

func (t Target) at() Address { return Address{t.Host, t.Port} }

// otherAnswer is how long the other address gets once one of them answered.
const otherAnswer = 5 * time.Second

// askKeys asks every route for its host key. It is ready at once when one of
// them shows the key want.
func askKeys(ctx context.Context, routes []Target, want string) (lines []string, errs []error) {
	type answer struct {
		route int
		line  string
		err   error
	}
	answers := make(chan answer, len(routes))
	lines, errs = make([]string, len(routes)), make([]error, len(routes))
	for i, t := range routes {
		errs[i] = fmt.Errorf("%w at %s", ErrOffline, t.at())
		go func() {
			line, err := ProbeHostKey(ctx, t)
			answers <- answer{i, line, err}
		}()
	}
	var enough <-chan time.Time
	for range routes {
		select {
		case a := <-answers:
			lines[a.route], errs[a.route] = a.line, a.err
			if a.err != nil {
				continue
			}
			if a.line == want {
				return
			}
			enough = time.After(otherAnswer)
		case <-enough:
			return
		}
	}
	return
}

// Probe asks the addresses of r for the host key of the server. The note is
// about an address that could not be checked from here.
func Probe(ctx context.Context, r SetupRequest) (line, note string, err error) {
	routes := r.target().routes()
	lines, errs := askKeys(ctx, routes, r.HostKey)
	if i := slices.Index(lines, r.HostKey); r.HostKey != "" && i >= 0 {
		return lines[i], "", nil
	}
	if len(routes) == 1 {
		return lines[0], "", errs[0]
	}
	switch {
	case errs[0] != nil && errs[1] != nil:
		return "", "", explainRoutes(ctx, routes, errs)
	case errs[0] != nil:
		return lines[1], unanswered(routes[0]), nil
	case errs[1] != nil:
		return lines[0], unanswered(routes[1]), nil
	case lines[0] != lines[1]:
		return lines[0], fmt.Sprintf("This is the host key of %s. %s", routes[0].at(), otherComputer(routes[1])), nil
	}
	return lines[0], "", nil
}

func unanswered(t Target) string {
	return fmt.Sprintf("%s does not answer from this network, which is often normal. espcrypt keeps trying it by itself.", t.at())
}

func otherComputer(t Target) string {
	return fmt.Sprintf("Another computer answers at %s from this network, often the router. espcrypt skips it, and keeps trying by itself.", t.at())
}

// SetAddresses changes where a server is; outside may be empty. One of them has
// to be this server right now, the note is about the other one.
func (m *Manager) SetAddresses(ctx context.Context, id string, inside, outside Address) (note string, err error) {
	r, err := m.Records.Get(id)
	if err != nil {
		return "", err
	}
	q := SetupRequest{Host: inside.Host, Port: inside.Port, Outside: outside.Host, OutsidePort: outside.Port, User: r.User}
	if err := CleanRequest(&q); err != nil {
		return "", err
	}
	r.Host, r.Port, r.Outside, r.OutsidePort = q.Host, q.Port, q.Outside, q.OutsidePort
	routes := r.Target().routes()
	lines, errs := askKeys(ctx, routes, "")
	if !slices.Contains(lines, r.HostKey) {
		for i, line := range lines {
			if line != "" {
				return "", fmt.Errorf("the server at %s has another host key (%s), so it is not the same server", routes[i].at(), Fingerprint(line))
			}
		}
		if len(routes) == 1 {
			return "", errs[0]
		}
		return "", explainRoutes(ctx, routes, errs)
	}
	for i, line := range lines {
		if line == "" {
			note = unanswered(routes[i])
		} else if line != r.HostKey {
			note = otherComputer(routes[i])
		}
	}
	if err := m.Records.save(&r); err != nil {
		return "", err
	}
	m.forget(r.ID)
	m.changed()
	return note, nil
}
