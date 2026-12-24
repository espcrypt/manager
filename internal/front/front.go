// Package front is what the app needs from whatever shows its pages: the
// window of the app, or a browser with espcrypt --web.
package front

import (
	"errors"
	"slices"

	"espcrypt/internal/i18n"
)

// ErrNone: nothing shows the pages (yet).
var ErrNone = errors.New("no window is open")

type Filter struct{ Name, Pattern string }

type Files struct {
	Title string
	// Folder is where to start, Name the proposed name of a new file.
	Folder, Name string
	Filters      []Filter
	Hidden       bool
	// InPlace: the file itself is used or changed, so a copy will not do.
	InPlace bool
	// Later: the file is read again after the call that asks for it.
	Later bool
}

// A Front answers "" (or nil) when the user chose nothing.
type Front interface {
	Emit(event string, data any)

	OpenFile(Files) (string, error)
	OpenFiles(Files) ([]string, error)
	OpenFolder(Files) (string, error)
	SaveFile(Files) (string, error)
	// Ask returns the button that was chosen; the last one is the safe one.
	Ask(title, message string, buttons ...string) (string, error)

	Clipboard() (string, error)
	SetClipboard(string) error

	Show()
	Hide()
	// Close puts the app away while it goes on in the background.
	Close()
	Quit()

	// Notifications reports whether they can be shown, and why not; clicked
	// gets the page of the one that was clicked.
	Notifications(clicked func(page string)) error
	NotificationsAllowed() bool
	Notify(id, title, body, page string) error

	// Screen shows the screen of a machine, from the socket at path.
	Screen(id, name, path string) error
}

var now Front

// Use sets who shows the pages. It is called once, before the app starts.
func Use(f Front) { now = f }

func Emit(event string, data any) {
	if now != nil {
		now.Emit(event, data)
	}
}

// in is o in the language of the user.
func (o Files) in() Files {
	o.Title = i18n.Text(o.Title)
	o.Filters = slices.Clone(o.Filters)
	for i := range o.Filters {
		o.Filters[i].Name = i18n.Text(o.Filters[i].Name)
	}
	return o
}

func OpenFile(o Files) (string, error) {
	if now == nil {
		return "", ErrNone
	}
	return now.OpenFile(o.in())
}

func OpenFiles(o Files) ([]string, error) {
	if now == nil {
		return nil, ErrNone
	}
	return now.OpenFiles(o.in())
}

func OpenFolder(o Files) (string, error) {
	if now == nil {
		return "", ErrNone
	}
	return now.OpenFolder(o.in())
}

func SaveFile(o Files) (string, error) {
	if now == nil {
		return "", ErrNone
	}
	return now.SaveFile(o.in())
}

func Ask(title, message string, buttons ...string) (string, error) {
	if now == nil {
		return "", ErrNone
	}
	shown := make([]string, len(buttons))
	for i, b := range buttons {
		shown[i] = i18n.Text(b)
	}
	answer, err := now.Ask(i18n.Text(title), i18n.Text(message), shown...)
	if i := slices.Index(shown, answer); i >= 0 {
		answer = buttons[i]
	}
	return answer, err
}

func Clipboard() (string, error) {
	if now == nil {
		return "", ErrNone
	}
	return now.Clipboard()
}

func SetClipboard(s string) error {
	if now == nil {
		return ErrNone
	}
	return now.SetClipboard(s)
}

func Show() {
	if now != nil {
		now.Show()
	}
}

func Hide() {
	if now != nil {
		now.Hide()
	}
}

func Close() {
	if now != nil {
		now.Close()
	}
}

func Quit() {
	if now != nil {
		now.Quit()
	}
}

func Notifications(clicked func(page string)) error {
	if now == nil {
		return ErrNone
	}
	return now.Notifications(clicked)
}

func NotificationsAllowed() bool { return now != nil && now.NotificationsAllowed() }

func Notify(id, title, body, page string) error {
	if now == nil {
		return ErrNone
	}
	return now.Notify(id, i18n.Text(title), i18n.Text(body), page)
}

func Screen(id, name, path string) error {
	if now == nil {
		return ErrNone
	}
	return now.Screen(id, name, path)
}
