// Package away tells when nobody is at the computer: its screen is locked, it
// goes to sleep, or nothing was typed or clicked for a while.
package away

import (
	"context"
	"time"
)

type Reason string

const (
	ScreenLocked Reason = "the screen was locked"
	Asleep       Reason = "the computer goes to sleep"
	Idle         Reason = "nobody used the computer"
)

// Rules is when to leave. After 0 is never.
type Rules struct {
	ScreenLock, Sleep bool
	After             time.Duration
	// Used is how long ago somebody used the app from another place than the
	// keyboard of this computer; nil when that cannot be.
	Used func() time.Duration
}

func (r Rules) idle() (time.Duration, bool) {
	d, ok := idleTime()
	if r.Used == nil {
		return d, ok
	}
	if u := r.Used(); !ok || u < d {
		return u, true
	}
	return d, true
}

const every = time.Second

// Watch calls leave each time a rule says that nobody is there, until ctx ends.
// For Asleep it has about a second before the computer stops.
func Watch(ctx context.Context, rules func() Rules, leave func(Reason)) {
	stop := onSleep(func() {
		if rules().Sleep {
			leave(Asleep)
		}
	})
	defer stop()
	t := time.NewTicker(every)
	defer t.Stop()
	w := watch{}
	step := func(rules func() Rules) Reason {
		r := rules()
		return w.step(r, screenLocked, r.idle)
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if why := step(rules); why != "" {
			leave(why)
		}
	}
}

type watch struct{ locked, idle bool }

// step reports each lock of the screen and each idle spell once: unlocking the
// board from elsewhere meanwhile is not undone every second.
func (w *watch) step(r Rules, screen func() (bool, bool), idle func() (time.Duration, bool)) Reason {
	var why Reason
	if r.After > 0 {
		if d, ok := idle(); ok {
			now := d >= r.After
			if now && !w.idle {
				why = Idle
			}
			w.idle = now
		}
	} else {
		w.idle = false
	}
	if r.ScreenLock {
		if now, ok := screen(); ok {
			if now && !w.locked {
				why = ScreenLocked
			}
			w.locked = now
		}
	} else {
		w.locked = false
	}
	return why
}

// Again is how often a board that stayed open for another computer hears that
// still nobody is at this one, so that the last one to leave locks it. The
// firmware counts on it.
const Again = 10 * time.Second

// Still tells whether nobody is back yet.
func Still(r Rules) bool {
	if locked, ok := screenLocked(); ok && locked {
		return true
	}
	d, ok := r.idle()
	return ok && r.After > 0 && d >= r.After
}
