package veracrypt

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// On macOS VeraCrypt opens a vault through a share on this computer, which a
// FUSE-T server called go-nfsv4 gives. VeraCrypt 1.26.29 does not stop that
// server when the vault is closed (CVE-2026-108982). Then the closed vault can
// still be read through it, and because every server answers to the name
// "fuse-t", macOS may ask an old one for the next vault and only says that there
// was a problem connecting to the server "fuse-t". So espcrypt stops the ones
// that no open vault uses.

// settled is the age from which a server without a share is a leftover, and not
// one that a vault is being opened with: VeraCrypt waits 5 seconds for a share.
const settled = 12 * time.Second

type process struct {
	pid, parent, group, user int
	age                      time.Duration
	command                  string
}

func (p process) same(o process) bool { return p.pid == o.pid && p.command == o.command }

// scene is what runs and what is open at one moment.
type scene struct {
	processes      []process
	mounts, images string          // what mount and hdiutil info say
	used           map[string]bool // the shares in them, mounted or with an open disk
}

var (
	// Up to 1.26.29 the shares are called mnt1, mnt2 and so on, later mnt-a8Xk2...
	shareName   = regexp.MustCompile(`\.veracrypt_aux_mnt(?:\d+|-\w+)`)
	shareServer = regexp.MustCompile(`(?:^|/)go-nfsv4\S*\s.*(/\S*/\.veracrypt_aux_mnt\S+)\s*$`)
	shareMount  = regexp.MustCompile(`(?m)^\S*fuse-t\S* on (/\S*/\.veracrypt_aux_mnt\S+) \((?:smbfs|nfs)\b`)
	textMount   = regexp.MustCompile(`/VeraCrypt\.app/Contents/MacOS/VeraCrypt --text .*--mount `)
)

// share is the name of the share that p serves, or empty.
func (p process) share() string {
	if m := shareServer.FindStringSubmatch(p.command); m != nil {
		return shareName.FindString(m[1])
	}
	return ""
}

// readProcesses reads the columns pid, ppid, pgid, uid, etime and command of ps.
func readProcesses(out string) []process {
	var list []process
	for line := range strings.Lines(out) {
		var p process
		rest := line
		var word string
		ok := true
		for i := range 5 {
			word, rest, _ = strings.Cut(strings.TrimLeft(rest, " \t"), " ")
			if i == 4 {
				p.age, ok = readAge(word)
				break
			}
			n, err := strconv.Atoi(word)
			if err != nil {
				ok = false
				break
			}
			*[]*int{&p.pid, &p.parent, &p.group, &p.user}[i] = n
		}
		if p.command = strings.TrimSpace(rest); ok && p.pid > 1 && p.command != "" {
			list = append(list, p)
		}
	}
	return list
}

// readAge reads [[days-]hours:]minutes:seconds.
func readAge(s string) (time.Duration, bool) {
	total := 0
	if days, rest, ok := strings.Cut(s, "-"); ok {
		n, err := strconv.Atoi(days)
		if err != nil {
			return 0, false
		}
		total, s = n*24, rest
	} else if strings.Count(s, ":") == 1 {
		s = "0:" + s
	}
	parts := strings.Split(s, ":")
	if len(parts) != 3 {
		return 0, false
	}
	for i, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil {
			return 0, false
		}
		if i > 0 {
			total *= 60
		}
		total += n
	}
	return time.Duration(total) * time.Second, true
}

func newScene(processes []process, mounts, images string) scene {
	s := scene{processes, mounts, images, map[string]bool{}}
	for _, name := range shareName.FindAllString(mounts+"\n"+images, -1) {
		s.used[name] = true
	}
	return s
}

// mounted tells whether something is mounted on dir.
func (s scene) mounted(dir string) bool {
	return dir != "" && strings.Contains(s.mounts, " on "+dir+" (")
}

// orphans are the mounted shares without a server: macOS keeps trying to
// connect to it, and nothing in them can be read or saved any more.
func (s scene) orphans() []string {
	served := map[string]bool{}
	for _, p := range s.processes {
		name := p.share()
		if name == "" && strings.Contains(p.command, "go-nfsv4") {
			return nil // it may be the server of any share
		}
		served[name] = true
	}
	var dirs []string
	for _, m := range shareMount.FindAllStringSubmatch(s.mounts, -1) {
		if !served[shareName.FindString(m[1])] {
			dirs = append(dirs, m[1])
		}
	}
	return dirs
}

// disk is the disk that macOS made of the image in a share, or empty.
func (s scene) disk(dir string) string {
	_, rest, ok := strings.Cut(s.images, " "+dir+"/")
	if !ok {
		return ""
	}
	for line := range strings.Lines(rest) {
		if strings.HasPrefix(line, "=====") {
			break
		}
		if strings.HasPrefix(line, "/dev/disk") {
			return strings.Fields(line)[0]
		}
	}
	return ""
}

// idle tells that VeraCrypt has nothing open at all.
func (s scene) idle() bool { return !strings.Contains(s.mounts+s.images, "veracrypt_aux") }

// closing are the processes of the shares that were open in s and are not any
// more in now: those of the vault that was just closed.
func (s scene) closing(now scene) []process {
	var list []process
	for _, p := range s.processes {
		if name := p.share(); name != "" && s.used[name] && !now.used[name] || now.idle() && textMount.MatchString(p.command) {
			list = append(list, p)
		}
	}
	return list
}

// leftovers finds the servers that nothing uses, and the parts of VeraCrypt
// that belong to them. closed are known to be done, whatever their age.
func (s scene) leftovers(me int, closed []process) (servers, helpers []process) {
	done := func(p process) bool {
		return p.user == me && (p.age >= settled || slices.ContainsFunc(closed, p.same))
	}
	groups := map[int]bool{}
	for _, p := range s.processes {
		if name := p.share(); name != "" && !s.used[name] && done(p) {
			servers, groups[p.group] = append(servers, p), true
		}
	}
	for _, p := range s.processes {
		if len(servers) > 0 && p.parent == 1 && textMount.MatchString(p.command) && (groups[p.group] || s.idle()) && done(p) {
			helpers = append(helpers, p)
		}
	}
	return servers, helpers
}

// still gives the ones of list that run now.
func (s scene) still(list []process) []process {
	return slices.DeleteFunc(slices.Clone(list), func(p process) bool { return !slices.ContainsFunc(s.processes, p.same) })
}

// older compares versions such as 1.26.29. An unknown one is not older.
func older(version, than string) bool {
	a, b := numbers(version), numbers(than)
	return a != nil && slices.Compare(a, b) < 0
}

func numbers(version string) []int {
	var list []int
	for part := range strings.SplitSeq(strings.TrimSpace(version), ".") {
		n, err := strconv.Atoi(part)
		if err != nil {
			return nil
		}
		list = append(list, n)
	}
	return list
}
