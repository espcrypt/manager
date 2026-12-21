package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"espcrypt/internal/testboard"
)

func (l lab) wire(t *testing.T, m *Manager) *testboard.Wire {
	t.Helper()
	w, err := testboard.NewWire(net.JoinHostPort(l.host, fmt.Sprint(l.port)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(w.Close)
	m.Dial = func(ctx context.Context, _ string) (net.Conn, error) {
		return netDial(ctx, fmt.Sprintf("127.0.0.1:%d", w.Port()))
	}
	return w
}

func transferred(t *testing.T, m *Manager, req TransferRequest) Transfer {
	t.Helper()
	s, err := m.StartTransfer(req)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	s, err = m.WaitTransfer(ctx, s.ID)
	if err != nil || s.State != TransferDone {
		t.Fatalf("%s %v: %s %v %v", req.Kind, req.Paths, s.State, s.Errors, err)
	}
	return s
}

func put(t *testing.T, name string, data []byte) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return name
}

func contents(t *testing.T, fs FS, name string) []byte {
	t.Helper()
	r, _, err := fs.Open(context.Background(), name)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	defer r.Close()
	data, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return data
}

func names(t *testing.T, fs FS, dir string) string {
	t.Helper()
	list, err := fs.List(context.Background(), dir)
	if err != nil {
		t.Fatalf("%s: %v", dir, err)
	}
	var out []string
	for _, e := range list {
		out = append(out, e.Name)
	}
	return strings.Join(out, "|")
}

func some(n int) []byte { b := make([]byte, n); _, _ = rand.Read(b); return b }

func TestFiles(t *testing.T) {
	one, two, r, a, _ := twoPCs(t)
	ctx := context.Background()
	v, err := one.CreateVault(ctx, r.ID, "Family photos")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := one.CreateVault(ctx, r.ID, "family Photos"); err == nil {
		t.Fatal("two vaults can have the same name")
	}
	plain, err := one.Files(r.ID)
	if err != nil {
		t.Fatal(err)
	}
	home, err := plain.Home(ctx)
	if err != nil {
		t.Fatal(err)
	}
	base := home + "/browse-" + newID()
	if err := plain.Mkdir(ctx, base); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = plain.Remove(ctx, base, true) }()

	local := t.TempDir()
	big := some(9<<20 + 123)
	long := strings.Repeat("långt ", 34) + ".txt"
	put(t, filepath.Join(local, "Trip", "big.bin"), big)
	put(t, filepath.Join(local, "Trip", "empty.txt"), nil)
	put(t, filepath.Join(local, "Trip", "deep", "er", "note.txt"), []byte("hello"))
	put(t, filepath.Join(local, "Trip", long), []byte("long name"))
	if err := os.MkdirAll(filepath.Join(local, "Trip", "nothing here"), 0o755); err != nil {
		t.Fatal(err)
	}

	for _, spot := range []struct{ place, dir string }{{FilesPlace(r.ID), base}, {v.Place, "/"}} {
		fs, err := one.Place(spot.place)
		if err != nil {
			t.Fatal(err)
		}
		put(t, filepath.Join(local, "Trip", "deep", "er", "note.txt"), []byte("hello"))
		up := TransferRequest{Kind: "copy", From: LocalPlace, Paths: []string{filepath.Join(local, "Trip")}, To: spot.place, Dir: spot.dir}
		s := transferred(t, one, up)
		if s.Files != 4 || s.FilesDone != 4 || s.Done != s.Total || s.Total != int64(len(big))+14 {
			t.Fatalf("%+v", s)
		}
		trip := fs.Join(spot.dir, "Trip")
		if got := names(t, fs, trip); got != strings.Join([]string{"deep", "nothing here", "big.bin", "empty.txt", long}, "|") {
			t.Fatalf("%s", got)
		}
		if !bytes.Equal(contents(t, fs, trip+"/big.bin"), big) || string(contents(t, fs, trip+"/deep/er/note.txt")) != "hello" || string(contents(t, fs, trip+"/"+long)) != "long name" {
			t.Fatal("the files did not arrive the same")
		}
		if c, err := one.Conflicts(ctx, up); err != nil || len(c) != 1 {
			t.Fatalf("%v %v", c, err)
		}
		if s := transferred(t, one, up); s.Names[0] != "Trip (2)" {
			t.Fatalf("%+v", s)
		}
		put(t, filepath.Join(local, "Trip", "deep", "er", "note.txt"), []byte("hello again"))
		up.Policy = PolicySkip
		if s := transferred(t, one, up); s.Skipped != 4 || string(contents(t, fs, trip+"/deep/er/note.txt")) != "hello" {
			t.Fatalf("%+v", s)
		}
		up.Policy = PolicyReplace
		transferred(t, one, up)
		if string(contents(t, fs, trip+"/deep/er/note.txt")) != "hello again" || names(t, fs, spot.dir) != "Trip|Trip (2)" {
			t.Fatal("replace did not replace")
		}

		down := t.TempDir()
		transferred(t, one, TransferRequest{Kind: "copy", From: spot.place, Paths: []string{trip}, To: LocalPlace, Dir: down})
		if back, err := os.ReadFile(filepath.Join(down, "Trip", "big.bin")); err != nil || !bytes.Equal(back, big) {
			t.Fatalf("the download is not the same: %v", err)
		}
		if _, err := os.Stat(filepath.Join(down, "Trip", "nothing here")); err != nil {
			t.Fatal(err)
		}

		transferred(t, one, TransferRequest{Kind: "copy", From: spot.place, Paths: []string{trip + "/big.bin", trip + "/" + long}, To: spot.place, Dir: trip})
		if got := names(t, fs, trip); !strings.Contains(got, "big (2).bin") || strings.Count(got, ".txt") != 3 {
			t.Fatalf("%s", got)
		}
		transferred(t, one, TransferRequest{Kind: "move", From: spot.place, Paths: []string{trip + "/deep"}, To: spot.place, Dir: fs.Join(spot.dir, "Trip (2)"), Policy: PolicyReplace})
		if got := string(contents(t, fs, fs.Join(spot.dir, "Trip (2)")+"/deep/er/note.txt")); got != "hello again" || strings.Contains(names(t, fs, trip), "deep") {
			t.Fatalf("moving into a folder with the same name: %q", got)
		}
		if err := fs.Rename(ctx, trip+"/"+long, trip+"/short.txt", false); err != nil {
			t.Fatal(err)
		}
		if err := fs.Rename(ctx, trip+"/short.txt", trip+"/big.bin", false); !errors.Is(err, ErrExists) {
			t.Fatalf("a rename replaced another file: %v", err)
		}
		if err := fs.Rename(ctx, trip, trip+"/inside", false); err == nil {
			t.Fatal("a folder went into itself")
		}
		transferred(t, one, TransferRequest{Kind: "delete", From: spot.place, Paths: []string{fs.Join(spot.dir, "Trip (2)"), trip + "/big.bin"}})
		if got := names(t, fs, spot.dir); got != "Trip" {
			t.Fatalf("%s", got)
		}
	}

	transferred(t, one, TransferRequest{Kind: "move", From: v.Place, Paths: []string{"/Trip"}, To: FilesPlace(r.ID), Dir: base + "/Trip"})
	fs, _ := one.Place(v.Place)
	if got := names(t, fs, "/"); got != "" || !strings.Contains(names(t, plain, base+"/Trip/Trip"), "short.txt") {
		t.Fatalf("moving out of the vault left %q", got)
	}
	left, err := a.Run(ctx, "ls -A "+Quote(r.Path(Vaults, v.ID, "data"))+" "+Quote(r.Path(".espcrypt", "tmp")), nil)
	if err != nil || strings.Contains(left, "longname") || len(strings.Fields(left)) != 4 {
		t.Fatalf("something was left in the vault: %q %v", left, err)
	}
	for _, bad := range []string{r.Folder, home, r.Path(Vaults, v.ID), r.Path("machines"), "/", r.Path(".espcrypt", "server.json")} {
		if err := plain.Remove(ctx, bad, true); !errors.Is(err, ErrProtected) {
			t.Fatalf("%s could be deleted: %v", bad, err)
		}
		if err := plain.Rename(ctx, bad, base+"/x", false); !errors.Is(err, ErrProtected) {
			t.Fatalf("%s could be moved: %v", bad, err)
		}
	}
	list, err := two.Vaults(ctx, r.ID)
	if err != nil || len(list) != 1 || list[0].Name != "Family photos" || list[0].Open {
		t.Fatalf("%+v %v", list, err)
	}
	if _, err := two.Place(v.Place); err == nil {
		t.Fatal("a closed vault can be used")
	}
	if err := one.RenameVault(ctx, r.ID, v.ID, "Photos"); err != nil {
		t.Fatal(err)
	}
	if err := one.DeleteVault(ctx, r.ID, v.ID); err != nil {
		t.Fatal(err)
	}
	if list, _ = two.Vaults(ctx, r.ID); len(list) != 0 {
		t.Fatalf("%+v", list)
	}
}

func shared(t *testing.T) (one, two *Manager, r Record, v VaultInfo, a, b FS) {
	t.Helper()
	workPoll = 100 * time.Millisecond
	one, two, r, _, _ = twoPCs(t)
	one.WorkDir, two.WorkDir = filepath.Join(t.TempDir(), "one"), filepath.Join(t.TempDir(), "two")
	v, err := one.CreateVault(context.Background(), r.ID, "Shared")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := two.OpenVault(context.Background(), r.ID, v.ID); err != nil {
		t.Fatal(err)
	}
	if a, err = one.Place(v.Place); err != nil {
		t.Fatal(err)
	}
	if b, err = two.Place(v.Place); err != nil {
		t.Fatal(err)
	}
	return
}

func TestTwoComputersOneVault(t *testing.T) {
	one, two, _, v, a, b := shared(t)
	ctx := context.Background()
	dirs := []string{t.TempDir(), t.TempDir()}
	const each = 30
	var wg sync.WaitGroup
	for i, m := range []*Manager{one, two} {
		folder := filepath.Join(dirs[i], "Work")
		for n := range each {
			put(t, filepath.Join(folder, fmt.Sprintf("same %d.txt", n)), []byte(fmt.Sprintf("pc %d file %d", i, n)))
			put(t, filepath.Join(folder, fmt.Sprintf("own %d %d.txt", i, n)), []byte(fmt.Sprintf("own %d %d", i, n)))
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, err := m.StartTransfer(TransferRequest{Kind: "copy", From: LocalPlace, Paths: []string{folder}, To: v.Place, Dir: "/", Policy: PolicySkip})
			if err != nil {
				t.Error(err)
				return
			}
			if s, err = m.WaitTransfer(ctx, s.ID); err != nil || s.State != TransferDone {
				t.Errorf("%+v %v", s, err)
			}
		}()
	}
	wg.Wait()
	list, err := b.List(ctx, "/Work")
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, e := range list {
		have[string(contents(t, a, "/Work/"+e.Name))] = true
	}
	for i := range 2 {
		for n := range each {
			if !have[fmt.Sprintf("own %d %d", i, n)] {
				t.Fatalf("own file %d of computer %d is gone", n, i)
			}
		}
	}
	for n := range each {
		if !have[fmt.Sprintf("pc 0 file %d", n)] && !have[fmt.Sprintf("pc 1 file %d", n)] {
			t.Fatalf("file %d is gone on both", n)
		}
	}

	if err := a.Write(ctx, "/plan.txt", strings.NewReader("first"), time.Now(), ExpectNone); err != nil {
		t.Fatal(err)
	}
	fa, err := one.OpenForEdit(ctx, v.Place, "/plan.txt", nil)
	if err != nil {
		t.Fatal(err)
	}
	fb, err := two.OpenForEdit(ctx, v.Place, "/plan.txt", nil)
	if err != nil {
		t.Fatal(err)
	}
	put(t, fa.Local, []byte("from one"))
	put(t, fb.Local, []byte("from two"))
	waitFor(t, "both saves", func() bool { return one.OpenFiles()[0].Saved > 0 && two.OpenFiles()[0].Saved > 0 })
	put(t, fa.Local, []byte("from one, later"))
	put(t, fb.Local, []byte("from two, later"))
	if err := one.CloseFile(ctx, fa.ID, false); err != nil {
		t.Fatal(err)
	}
	if err := two.CloseFile(ctx, fb.ID, false); err != nil {
		t.Fatal(err)
	}
	all := names(t, a, "/")
	if strings.Count(all, "conflict from pc-") != 1 {
		t.Fatalf("there is no conflict copy: %s", all)
	}
	found := map[string]bool{}
	for _, n := range strings.Split(all, "|") {
		if strings.HasSuffix(n, ".txt") {
			found[string(contents(t, b, "/"+n))] = true
		}
	}
	if !found["from one, later"] || !found["from two, later"] {
		t.Fatalf("a version was lost: %v", found)
	}
	for _, m := range []*Manager{one, two} {
		if left, _ := os.ReadDir(m.WorkDir); len(left) != 0 {
			t.Fatalf("working copies stayed behind: %v", left)
		}
	}
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for till := time.Now().Add(25 * time.Second); !ok(); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(till) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func TestBrokenNetwork(t *testing.T) {
	l := testServer(t)
	one, two, r, v, _, b := shared(t)
	ctx := context.Background()
	wire := l.wire(t, one)
	one.mu.Lock()
	old := one.conns[r.ID]
	delete(one.conns, r.ID)
	one.mu.Unlock()
	old.Close()

	wire.Slow(time.Millisecond, 8<<20)
	big := some(12 << 20)
	src := put(t, filepath.Join(t.TempDir(), "film.bin"), big)
	s, err := one.StartTransfer(TransferRequest{Kind: "copy", From: LocalPlace, Paths: []string{src}, To: v.Place, Dir: "/"})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		time.Sleep(500 * time.Millisecond)
		wire.Kill()
	}
	if s, err = one.WaitTransfer(ctx, s.ID); err != nil || s.State != TransferDone {
		t.Fatalf("%+v %v", s, err)
	}
	if !bytes.Equal(contents(t, b, "/film.bin"), big) || names(t, b, "/") != "film.bin" {
		t.Fatal("the file is not the same after the network broke")
	}

	wire.Slow(0, 0)
	if err := b.Write(ctx, "/letter.txt", strings.NewReader("draft"), time.Now(), ExpectNone); err != nil {
		t.Fatal(err)
	}
	f, err := one.OpenForEdit(ctx, v.Place, "/letter.txt", nil)
	if err != nil {
		t.Fatal(err)
	}
	wire.Close()
	put(t, f.Local, []byte("written while the server was away"))
	waitFor(t, "the waiting message", func() bool { return one.OpenFiles()[0].State == WorkWaiting })
	if err := one.CloseFile(ctx, f.ID, false); err == nil {
		t.Fatal("a file with unsaved changes was closed")
	}
	one.CloseAll()
	var left []string
	_ = filepath.WalkDir(one.WorkDir, func(p string, d os.DirEntry, _ error) error {
		if d != nil && !d.IsDir() {
			data, _ := os.ReadFile(p)
			if bytes.Contains(data, []byte("written while")) || strings.Contains(p, "letter") {
				t.Errorf("readable data stayed in %s", p)
			}
			left = append(left, filepath.Base(p))
		}
		return nil
	})
	if len(left) < 3 {
		t.Fatalf("the change was not kept: %v", left)
	}
	one.Dial = nil
	runToken = []byte("after a restart")
	busy, _ := filepath.Glob(filepath.Join(one.WorkDir, "*", "busy"))
	old2 := time.Now().Add(-time.Hour)
	for _, n := range busy {
		_ = os.Chtimes(n, old2, old2)
	}
	if n, err := one.Recover(ctx, r.ID); err != nil || n != 1 {
		t.Fatalf("%d %v", n, err)
	}
	if got := string(contents(t, b, "/letter.txt")); got != "written while the server was away" {
		t.Fatalf("%q", got)
	}
	_ = two
}

func TestOfficialGocryptfs(t *testing.T) {
	binary := os.Getenv("GOCRYPTFS")
	if binary == "" {
		t.Skip("set GOCRYPTFS to a gocryptfs program that runs on the test server")
	}
	program, err := os.ReadFile(binary)
	if err != nil {
		t.Skip(err)
	}
	one, _, r, v, a, _ := shared(t)
	ctx := context.Background()
	_, conn, err := one.Open(r.ID)
	if err != nil {
		t.Fatal(err)
	}
	files, err := conn.SFTP(ctx)
	if err != nil {
		t.Fatal(err)
	}
	tool, mount := r.Path("gocryptfs"), r.Path("mount")
	if err := writeFile(files, tool+".new", tool, program, 0o700); err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("0123456789", 20) + ".txt"
	big := some(3<<20 + 5)
	for name, data := range map[string][]byte{"/ours.txt": []byte("written by espcrypt"), "/big.bin": big, "/" + long: []byte("long"), "/empty": nil} {
		if err := a.Write(ctx, name, bytes.NewReader(data), time.Now(), ExpectNone); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.Mkdir(ctx, "/folder"); err != nil {
		t.Fatal(err)
	}
	key, err := one.VaultKey(r.ID, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	script := `set -e; mkdir -p "$2"; "$1" -q -extpass "echo $4" "$3" "$2"; trap 'fusermount3 -u "$2" || fusermount -u "$2"' EXIT
cat "$2/ours.txt"; echo; sha256sum < "$2/big.bin" | cut -d' ' -f1; cat "$2/$5"; echo; wc -c < "$2/empty"
echo "written by gocryptfs" > "$2/folder/theirs.txt"; mkdir "$2/sub"; head -c 200000 /dev/zero > "$2/sub/zeros"; truncate -s 1M "$2/sub/hole"; echo tail >> "$2/sub/hole"; echo l > "$2/sub/$5"; "$1" -fsck -q -extpass "echo $4" "$3"`
	out, err := conn.Run(ctx, withArgs(script, tool, mount, key.Folder, key.Password, long), nil)
	if err != nil {
		t.Fatalf("%q %v", out, err)
	}
	sum, _, _ := hashFile(put(t, filepath.Join(t.TempDir(), "big"), big))
	if got := strings.Split(out, "\n"); len(got) < 4 || got[0] != "written by espcrypt" || got[1] != sum || got[2] != "long" || got[3] != "0" {
		t.Fatalf("gocryptfs reads something else: %q", out)
	}
	if got := string(contents(t, a, "/folder/theirs.txt")); got != "written by gocryptfs\n" {
		t.Fatalf("%q", got)
	}
	if got := contents(t, a, "/sub/zeros"); !bytes.Equal(got, make([]byte, 200000)) {
		t.Fatal("zeros")
	}
	if got := contents(t, a, "/sub/hole"); len(got) != 1<<20+5 || string(got[1<<20:]) != "tail\n" {
		t.Fatalf("a file with a hole has %d bytes", len(got))
	}
	if got := names(t, a, "/sub"); got != long+"|hole|zeros" {
		t.Fatal(got)
	}
}
