package desktop

import (
	"image"
	"math"
	"sync"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"espcrypt/internal/fastscreen"
)

// fast is the picture of a machine straight from QEMU, over the page.
type fast struct {
	mu    sync.Mutex
	link  *fastscreen.Link
	view  *fastscreen.View
	size  image.Point
	dpi   int
	asked *time.Timer
}

// Area is a part of the page, in its own pixels, and how large one of those is.
type Area struct {
	X     float64 `json:"x"`
	Y     float64 `json:"y"`
	W     float64 `json:"w"`
	H     float64 `json:"h"`
	Scale float64 `json:"scale"`
}

func (a Area) rect() image.Rectangle {
	px := func(v float64) int { return int(math.Round(v * a.Scale)) }
	return image.Rect(px(a.X), px(a.Y), px(a.X+a.W), px(a.Y+a.H))
}

// FastPicture shows the picture at the speed of the monitor. False: this
// machine cannot do that, and the page shows it.
func (s *Screen) FastPicture(at Area) bool {
	f := &s.fast
	f.mu.Lock()
	defer f.mu.Unlock()
	if s.job.Picture == "" {
		return false
	}
	if f.link == nil {
		view, err := fastscreen.NewView(fastscreen.PageWindow())
		if err != nil {
			return false
		}
		link, err := fastscreen.Open(s.job.Picture, view)
		if err != nil {
			view.Close()
			return false
		}
		f.link, f.view, f.size = link, view, image.Point{}
		go func() {
			<-link.Gone()
			f.mu.Lock()
			if f.link == link {
				f.link, f.view = nil, nil
			}
			f.mu.Unlock()
			view.Close()
			runtime.EventsEmit(s.ctx, "screen:slow")
		}()
	}
	r := at.rect()
	f.view.Place(r)
	if r.Size() != f.size && !r.Empty() {
		f.size, f.dpi = r.Size(), int(96*at.Scale)
		if f.asked != nil {
			f.asked.Stop()
		}
		// Not at every step while the window is being pulled larger.
		f.asked = time.AfterFunc(120*time.Millisecond, f.fit)
	}
	return true
}

func (f *fast) fit() {
	f.mu.Lock()
	link, size, dpi := f.link, f.size, f.dpi
	f.mu.Unlock()
	if link != nil {
		_ = link.Fit(size.X, size.Y, dpi, fastscreen.Hertz(fastscreen.PageWindow()))
	}
}

// ShowThrough lets the page show there, over the picture.
func (s *Screen) ShowThrough(at Area, round float64) {
	s.fast.mu.Lock()
	defer s.fast.mu.Unlock()
	if s.fast.view != nil {
		s.fast.view.Hole(at.rect(), int(math.Round(round*at.Scale)))
	}
}
