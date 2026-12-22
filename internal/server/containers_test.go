package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestContainer(t *testing.T) {
	one, two, r, a, _ := twoPCs(t)
	ctx := context.Background()
	one.WorkDir, two.WorkDir = t.TempDir(), t.TempDir()
	data := some(6<<20 + 512)
	clear(data[2<<20 : 4<<20])
	id, err := one.AddContainer(ctx, r.ID, put(t, filepath.Join(t.TempDir(), "x.hc32"), data), ContainerConfig{Name: "Papers", Meta: json.RawMessage(`{"k":1}`)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	file, c, err := one.CheckOut(ctx, r.ID, id, false, nil)
	if err != nil || c.Name != "Papers" || string(c.Meta) != `{"k":1}` {
		t.Fatalf("%+v %v", c, err)
	}
	if got, _ := os.ReadFile(file); !bytes.Equal(got, data) {
		t.Fatal("the working copy is not the same")
	}
	var busy *BusyError
	if _, _, err := two.CheckOut(ctx, r.ID, id, false, nil); !errors.As(err, &busy) || busy.Owner.PC != "pc-one" {
		t.Fatalf("a second computer opened it too: %v", err)
	}
	if err := two.DropContainer(ctx, r.ID, id, false); !errors.As(err, &busy) {
		t.Fatalf("it was deleted while in use: %v", err)
	}
	if err := two.RenameContainer(ctx, r.ID, id, "x"); err == nil {
		t.Fatal("it was renamed while in use elsewhere")
	}
	edit := func(name string, at int64, text string) {
		f, err := os.OpenFile(name, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err := f.WriteAt([]byte(text), at); err != nil {
			t.Fatal(err)
		}
	}
	edit(file, 3<<20, "changed by one")
	var sent int64
	if note, err := one.CheckIn(ctx, r.ID, id, func(_, total int64) { sent = total }); err != nil || note != "" || sent != chunkSize {
		t.Fatalf("%q %v, %d bytes sent", note, err, sent)
	}
	file, _, err = two.CheckOut(ctx, r.ID, id, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(file); string(got[3<<20:3<<20+14]) != "changed by one" || len(got) != len(data) {
		t.Fatal("the change did not arrive")
	}
	edit(file, 10, "changed by two")

	taken, _, err := one.CheckOut(ctx, r.ID, id, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	edit(taken, 100, "after the take-over")
	note, err := two.CheckIn(ctx, r.ID, id, nil)
	if err != nil || !strings.Contains(note, "conflict from pc-two") {
		t.Fatalf("%q %v", note, err)
	}
	if _, err := one.CheckIn(ctx, r.ID, id, nil); err != nil {
		t.Fatal(err)
	}
	list, err := one.Containers(ctx, r.ID)
	if err != nil || len(list) != 2 || list[0].Owner != nil || list[1].Owner != nil {
		t.Fatalf("%+v %v", list, err)
	}
	for _, v := range list {
		file, _, err := two.CheckOut(ctx, r.ID, v.ID, false, nil)
		if err != nil {
			t.Fatal(err)
		}
		got, _ := os.ReadFile(file)
		if hasOne, hasTwo := bytes.Contains(got, []byte("after the take-over")), bytes.Contains(got, []byte("changed by two")); hasOne == hasTwo || hasOne != (v.Name == "Papers") {
			t.Fatalf("%s has the wrong version", v.Name)
		}
		if _, err := two.CheckIn(ctx, r.ID, v.ID, nil); err != nil {
			t.Fatal(err)
		}
		if err := two.DropContainer(ctx, r.ID, v.ID, false); err != nil {
			t.Fatal(err)
		}
	}
	left, err := a.Run(ctx, "ls -A "+Quote(r.Path(Containers))+" "+Quote(r.Path(".espcrypt", "tmp")), nil)
	if err != nil || len(strings.Fields(left)) != 2 {
		t.Fatalf("%q %v", left, err)
	}
	for _, m := range []*Manager{one, two} {
		if l, _ := os.ReadDir(filepath.Join(m.WorkDir, "containers")); len(l) != 0 {
			t.Fatal("a working copy stayed behind")
		}
	}
}
