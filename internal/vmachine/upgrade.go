package vmachine

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"

	"espcrypt/internal/server"
)

// source is where the disks of a machine are read from, in the QEMU form.
type source struct {
	disk, vars       string
	diskKey, varsKey string
	stop             []func()
}

func (s *source) close() {
	for _, f := range s.stop {
		f()
	}
	s.stop = nil
}

func (x *images) source(ctx context.Context, rec server.Record, id string, layout int) (*source, error) {
	if layout >= layoutSafe {
		if err := x.complete(); err != nil {
			return nil, err
		}
		return &source{disk: x.spec(x.disk), vars: x.spec(x.vars), diskKey: x.diskKey, varsKey: x.varsKey}, nil
	}
	s := &source{diskKey: hex.EncodeToString(rec.Derive(oldDisk, id)), varsKey: hex.EncodeToString(rec.Derive(oldVars, id))}
	open := func(name, secret string) (string, error) {
		d, ok := x.old[name]
		if !ok {
			return "", errors.New("the disk of this machine is not complete on the server")
		}
		b, err := x.lease.OldImage(ctx, d)
		if err != nil {
			return "", err
		}
		s.stop = append(s.stop, b.Close)
		return "driver=qcow2,encrypt.format=luks,encrypt.key-secret=" + secret + "," + b.Options("file.", x.lease.Session), nil
	}
	var err error
	if s.disk, err = open(oldDisk, "ec"); err == nil {
		s.vars, err = open(oldVars, "ec")
	}
	if err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}

// Upgrade gives a machine of an older espcrypt disks that are encrypted
// completely. The old disks stay until the copy is checked and in use; when it
// stops halfway, the machine is as it was and it can simply run again.
func (r *Remote) Upgrade(ctx context.Context, serverID, id string) error {
	free, err := r.hold(id)
	if err != nil {
		return err
	}
	defer free()
	if !Detect().Installed {
		return errors.New("QEMU is not installed yet")
	}
	rec, conn, _, err := r.idle(ctx, serverID, id)
	if err != nil {
		return err
	}
	x, err := r.images(ctx, rec, conn, id, false)
	if err != nil {
		return err
	}
	defer x.close()
	// Read again now that no other computer can change it.
	f, err := r.read(ctx, rec, conn, id)
	if err != nil {
		return err
	}
	vm := f.here(id)
	if vm.Layout >= layoutSafe {
		return nil
	}
	items, err := r.Servers.Items(ctx, rec, conn, server.Machines)
	if err != nil {
		return err
	}
	room, err := r.Servers.Check(ctx, rec.ID)
	if err != nil {
		return err
	}
	for _, it := range items {
		if need := it.Used + it.Used/20 + 256<<20; it.ID == id && room.Free < need {
			return fmt.Errorf("the server needs %.1f GB free for this, and has %.1f GB. The old disk is deleted when the new one is checked", float64(need)/(1<<30), float64(room.Free)/(1<<30))
		}
	}
	size, err := varsFor(vm.Arch)
	if err != nil {
		return err
	}
	r.progress("Making room on the server", 0, 0)
	for _, b := range []*server.Bridge{x.disk, x.vars} {
		if b != nil {
			b.Close()
		}
	}
	x.disk, x.vars = nil, nil
	if err := r.Servers.MakeImage(ctx, conn, server.Machines, id, newDisk, imageSize(vm.DiskGB)); err != nil {
		return err
	}
	if err := r.Servers.MakeImage(ctx, conn, server.Machines, id, newVars, varsImage); err != nil {
		return err
	}
	// An unfinished copy only takes room.
	started := false
	defer func() {
		if !started {
			_ = x.lease.Prune(context.WithoutCancel(ctx), "new")
		}
	}()
	if err := x.serve(ctx); err != nil {
		return err
	}
	if err := x.complete(); err != nil {
		return err
	}
	from, err := x.source(ctx, rec, id, layoutOld)
	if err != nil {
		return err
	}
	defer from.close()
	if err := x.format(ctx, vm.DiskGB, size); err != nil {
		return err
	}
	for _, d := range []struct {
		to            *server.Bridge
		key, from, at string
	}{{x.disk, x.diskKey, from.disk, from.diskKey}, {x.vars, x.varsKey, from.vars, from.varsKey}} {
		// The two disks have a key of their own.
		secrets := []string{"ec", d.at, "ecnew", d.key}
		to := diskSpec(d.to, "ecnew", x.lease.Session, 20)
		if err := x.toolWith(ctx, secrets, "Making the disk safer", "convert", "-p", "-n", "-W", "-m", "16", "--image-opts", "--target-image-opts", d.from, to); err != nil {
			return err
		}
		if err := x.equal(ctx, secrets, d.from, to); err != nil {
			return err
		}
	}
	vm.Layout = layoutSafe
	next := vm
	next.Rev++
	started = true
	if err := r.Servers.WriteConfig(ctx, rec, conn, server.Machines, id, x.lease.Session, driveOf(next)); err != nil {
		return err
	}
	from.close()
	if err := x.lease.Prune(context.WithoutCancel(ctx), "old"); err != nil {
		r.logf("warn", "[VM] %s: %v", vm.Name, err)
	}
	r.logf("info", "[VM] The disk of %s on %s is now encrypted completely", vm.Name, rec.Name)
	r.changed()
	return nil
}
