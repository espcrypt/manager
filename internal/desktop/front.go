package desktop

import (
	"context"
	"errors"
	goruntime "runtime"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"espcrypt/internal/front"
)

// window shows the pages in the window of the app.
type window struct{ ctx context.Context }

func (w window) Emit(event string, data any) { runtime.EventsEmit(w.ctx, event, data) }

func filters(o front.Files) []runtime.FileFilter {
	var out []runtime.FileFilter
	for _, f := range o.Filters {
		out = append(out, runtime.FileFilter{DisplayName: f.Name, Pattern: f.Pattern})
	}
	return out
}

func open(o front.Files) runtime.OpenDialogOptions {
	return runtime.OpenDialogOptions{Title: o.Title, DefaultDirectory: o.Folder, DefaultFilename: o.Name, Filters: filters(o), ShowHiddenFiles: o.Hidden, CanCreateDirectories: true}
}

func (w window) OpenFile(o front.Files) (string, error) {
	return runtime.OpenFileDialog(w.ctx, open(o))
}

func (w window) OpenFiles(o front.Files) ([]string, error) {
	return runtime.OpenMultipleFilesDialog(w.ctx, open(o))
}

func (w window) OpenFolder(o front.Files) (string, error) {
	return runtime.OpenDirectoryDialog(w.ctx, open(o))
}

func (w window) SaveFile(o front.Files) (string, error) {
	return runtime.SaveFileDialog(w.ctx, runtime.SaveDialogOptions{Title: o.Title, DefaultDirectory: o.Folder, DefaultFilename: o.Name, Filters: filters(o), CanCreateDirectories: true})
}

func (w window) Ask(title, message string, buttons ...string) (string, error) {
	safe := buttons[len(buttons)-1]
	o := runtime.MessageDialogOptions{Type: runtime.QuestionDialog, Title: title, Message: message,
		Buttons: buttons, DefaultButton: safe, CancelButton: safe}
	if goruntime.GOOS != "darwin" {
		// Only this name makes the safe button the default one on Windows.
		o.DefaultButton = "No"
	}
	answer, err := runtime.MessageDialog(w.ctx, o)
	return chosen(answer, buttons), err
}

// chosen is the button that belongs to an answer. Windows and Linux only have
// Yes and No, whatever the buttons are called: Yes is the first one.
func chosen(answer string, buttons []string) string {
	for _, b := range buttons {
		if answer == b {
			return b
		}
	}
	if answer == "Yes" {
		return buttons[0]
	}
	return buttons[len(buttons)-1]
}

func (w window) Clipboard() (string, error)  { return runtime.ClipboardGetText(w.ctx) }
func (w window) SetClipboard(s string) error { return runtime.ClipboardSetText(w.ctx, s) }

func (w window) Show() {
	runtime.WindowUnminimise(w.ctx)
	runtime.WindowShow(w.ctx)
}

func (w window) Hide() { runtime.WindowHide(w.ctx) }

func (w window) Close() {
	if goruntime.GOOS == "darwin" {
		runtime.Hide(w.ctx)
	} else {
		runtime.WindowHide(w.ctx)
	}
}

func (w window) Quit() { runtime.Quit(w.ctx) }

func (w window) Notifications(clicked func(page string)) error {
	if err := runtime.InitializeNotifications(w.ctx); err != nil {
		return err
	}
	if !runtime.IsNotificationAvailable(w.ctx) {
		return errors.New("not in this build")
	}
	if !w.NotificationsAllowed() {
		_, _ = runtime.RequestNotificationAuthorization(w.ctx)
	}
	runtime.OnNotificationResponse(w.ctx, func(r runtime.NotificationResult) {
		if r.Error == nil {
			page, _ := r.Response.UserInfo["page"].(string)
			clicked(page)
		}
	})
	return nil
}

func (w window) NotificationsAllowed() bool {
	ok, err := runtime.CheckNotificationAuthorization(w.ctx)
	return err == nil && ok
}

func (w window) Notify(id, title, body, page string) error {
	return runtime.SendNotification(w.ctx, runtime.NotificationOptions{ID: id, Title: title, Body: body, Data: map[string]interface{}{"page": page}})
}

func (w window) Screen(id, name, path string) error { return showScreen(id, name, path) }
