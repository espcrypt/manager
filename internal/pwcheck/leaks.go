package pwcheck

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"espcrypt/internal/pwdb"
)

// Leak is a password that is in a public list of stolen passwords.
type Leak struct {
	ID int `json:"id"`
	// Count is how often it is in there.
	Count int `json:"count"`
	// Updated belongs to the account as it was checked: after a change this no
	// longer says anything.
	Updated int64 `json:"updated"`
}

// RangeURL answers with every stolen password whose SHA-1 starts with the five
// characters behind it (Have I Been Pwned).
const RangeURL = "https://api.pwnedpasswords.com/range/"

const prefixLen = 5

var client = &http.Client{Timeout: 20 * time.Second}

// Leaks asks which passwords were stolen somewhere. Only the first five of the
// 40 characters of a hash leave this computer. About a thousand stolen
// passwords share those, and the comparing is done here.
func Leaks(ctx context.Context, url string, accounts []pwdb.Account, progress func(done, total int)) ([]Leak, error) {
	byPrefix := map[string]map[string][]int{}
	for i, a := range accounts {
		if a.Password == "" {
			continue
		}
		sum := sha1.Sum([]byte(a.Password))
		hash := strings.ToUpper(hex.EncodeToString(sum[:]))
		head, tail := hash[:prefixLen], hash[prefixLen:]
		if byPrefix[head] == nil {
			byPrefix[head] = map[string][]int{}
		}
		byPrefix[head][tail] = append(byPrefix[head][tail], i)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		mu     sync.Mutex
		wg     sync.WaitGroup
		failed error
		done   int
		out    = []Leak{}
		slots  = make(chan struct{}, 6)
	)
	progress(0, len(byPrefix))
	// The order of a map is random, so it says nothing about the accounts.
	for head, tails := range byPrefix {
		slots <- struct{}{}
		if ctx.Err() != nil {
			<-slots
			break
		}
		wg.Add(1)
		go func() {
			defer func() { <-slots; wg.Done() }()
			found, err := lookup(ctx, url, head, tails)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				if failed == nil {
					failed = err
				}
				cancel()
				return
			}
			for tail, count := range found {
				for _, i := range tails[tail] {
					out = append(out, Leak{ID: accounts[i].ID, Count: count, Updated: accounts[i].Updated})
				}
			}
			done++
			progress(done, len(byPrefix))
		}()
	}
	wg.Wait()
	if failed == nil {
		failed = ctx.Err()
	}
	if failed != nil {
		return nil, failed
	}
	return out, nil
}

func lookup(ctx context.Context, url, head string, tails map[string][]int) (map[string]int, error) {
	var last error
	for try := range 3 {
		if try > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Duration(try) * 2 * time.Second):
			}
		}
		found, again, err := request(ctx, url, head, tails)
		if err == nil || !again {
			return found, err
		}
		last = err
	}
	return nil, last
}

func request(ctx context.Context, url, head string, tails map[string][]int) (found map[string]int, again bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url+head, nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("User-Agent", "espcrypt-app")
	// Fills the answer with made-up lines, so that its size tells nothing.
	req.Header.Set("Add-Padding", "true")
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, false, ctx.Err()
		}
		// Not err itself: it holds the address, with the five characters.
		return nil, true, errors.New("the list of leaked passwords could not be reached; check your internet connection")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500, fmt.Errorf("the list of leaked passwords answered with %s", resp.Status)
	}
	found = map[string]int{}
	lines, valid := bufio.NewScanner(io.LimitReader(resp.Body, 4<<20)), 0
	for lines.Scan() {
		tail, number, ok := strings.Cut(strings.TrimSpace(lines.Text()), ":")
		count, err := strconv.Atoi(number)
		if !ok || err != nil || len(tail) != 40-prefixLen {
			continue
		}
		valid++
		// The made-up lines have 0.
		if _, mine := tails[strings.ToUpper(tail)]; mine && count > 0 {
			found[strings.ToUpper(tail)] = count
		}
	}
	if lines.Err() != nil {
		return nil, true, errors.New("the list of leaked passwords stopped halfway")
	}
	// A page of a hotel network, for example: never call that "not leaked".
	if valid == 0 {
		return nil, false, errors.New("something else than the list of leaked passwords answered; check your internet connection")
	}
	return found, false, nil
}
