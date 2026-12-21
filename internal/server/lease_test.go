package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"espcrypt/internal/testboard"
)

func twoPCs(t *testing.T) (first, second *Manager, r Record, a, b *Conn) {
	t.Helper()
	l := testServer(t)
	board := testboard.New("ESP32-S3 AABBCCDDEEFF")
	first, second = pcWith(t, "pc-one", board), pcWith(t, "pc-two", board)
	s, err := first.NewSetup(l.request(t, "lease-"+newID()), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	id := s.State().ServerID
	if r, a, err = first.Open(id); err != nil {
		t.Fatal(err)
	}
	if _, b, err = second.Open(id); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := first.Remove(context.Background(), id, RemoveOptions{ServerKey: true, BoardKey: true, Data: true}); err != nil {
			t.Errorf("remove: %v", err)
		}
	})
	return
}

func TestLease(t *testing.T) {
	one, two, r, a, b := twoPCs(t)
	ctx := context.Background()
	id := newID()
	if err := one.MakeImage(ctx, a, Machines, id, "disk", 4<<20); err != nil {
		t.Fatal(err)
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sshPub, _ := ssh.NewPublicKey(pub)
	mine := NewSession()
	lease, err := one.Acquire(ctx, r, a, Machines, id, mine, keyLine(sshPub), false)
	if err != nil {
		t.Fatal(err)
	}
	disks, err := lease.Serve(ctx)
	if err != nil {
		t.Fatal(err)
	}
	pipe, err := a.Dial(ctx, disks[0].Socket)
	if err != nil {
		t.Fatal(err)
	}
	disk, err := openNBD(pipe, mine)
	if err != nil {
		t.Fatal(err)
	}
	block := bytes.Repeat([]byte{7}, 4096)
	if _, err := disk.WriteAt(block, 8192); err != nil {
		t.Fatal(err)
	}

	var busy *BusyError
	if _, err := two.Acquire(ctx, r, b, Machines, id, NewSession(), "", false); !errors.As(err, &busy) || busy.Owner.PC != "pc-one" {
		t.Fatalf("a second computer was not refused: %v", err)
	}
	items, err := two.Items(ctx, r, b, Machines)
	if err != nil || len(items) != 1 || items[0].Owner == nil || items[0].Owner.PC != "pc-one" {
		t.Fatalf("%+v %v", items, err)
	}
	if err := two.WriteConfig(ctx, r, b, Machines, id, NewSession(), map[string]string{"a": "b"}); !errors.Is(err, ErrLost) {
		t.Fatalf("a second computer could change the settings: %v", err)
	}

	signer, _ := ssh.NewSignerFromKey(priv)
	client, err := dial(ctx, r.Target(), []ssh.AuthMethod{ssh.PublicKeys(signer)})
	if err != nil {
		t.Fatalf("the session key does not sign in: %v", err)
	}
	defer client.Close()
	if out, err := runOn(ctx, client, "cat /etc/passwd", nil); err == nil || strings.Contains(out, "root") {
		t.Fatalf("the session key runs other commands: %q %v", out, err)
	}
	if out, err := runOn(ctx, client, "beat", nil); err != nil || !strings.Contains(out, "ok") {
		t.Fatalf("beat: %q %v", out, err)
	}
	sealed, _ := SealConfig(r.Derive("config", id), Machines, id, map[string]string{"name": "from the session"})
	if out, err := runOn(ctx, client, "config", bytes.NewReader(sealed)); err != nil {
		t.Fatalf("config: %q %v", out, err)
	}
	var got map[string]string
	if err := two.ReadConfig(ctx, r, b, Machines, id, &got); err != nil || got["name"] != "from the session" {
		t.Fatalf("%v %v", got, err)
	}
	out, err := runOn(ctx, client, "serve again", nil)
	if err != nil || len(parseDisks(out)) != 1 {
		t.Fatalf("serve again: %q %v", out, err)
	}
	if _, err := disk.WriteAt(block, 0); err == nil {
		t.Fatal("the old connection still writes after a new one was opened")
	}
	pipe, err = client.Dial("unix", parseDisks(out)[0].Socket)
	if err != nil {
		t.Fatal(err)
	}
	disk, err = openNBD(pipe, mine)
	if err != nil {
		t.Fatal(err)
	}
	back := make([]byte, 4096)
	if _, err := disk.ReadAt(back, 8192); err != nil || !bytes.Equal(back, block) {
		t.Fatalf("the block is gone: %v", err)
	}

	other := NewSession()
	taken, err := two.Acquire(ctx, r, b, Machines, id, other, "", true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := disk.WriteAt(block, 0); err == nil {
		t.Fatal("the first computer still writes after the take-over")
	}
	if err := lease.Beat(ctx); !errors.Is(err, ErrLost) || !strings.Contains(err.Error(), "pc-two") {
		t.Fatalf("the first computer does not notice the take-over: %v", err)
	}
	if _, err := lease.Serve(ctx); !errors.Is(err, ErrLost) {
		t.Fatalf("the first computer opened the disk again: %v", err)
	}
	if c, err := dial(ctx, r.Target(), []ssh.AuthMethod{ssh.PublicKeys(signer)}); !errors.Is(err, ErrAuth) {
		if c != nil {
			c.Close()
		}
		t.Fatalf("the old session key still signs in: %v", err)
	}
	if err := taken.Release(ctx); err != nil {
		t.Fatal(err)
	}
	items, _ = one.Items(ctx, r, a, Machines)
	if len(items) != 1 || items[0].Owner != nil {
		t.Fatalf("%+v", items)
	}
	left, err := a.Run(ctx, "grep -c espcrypt-session ~/.ssh/authorized_keys; ls /tmp | grep espcrypt; pgrep -a qemu-nbd; true", nil)
	if err != nil || strings.TrimSpace(left) != "0" {
		t.Fatalf("something was left behind: %q %v", left, err)
	}
}
