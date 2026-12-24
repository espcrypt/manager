package desktop

import "testing"

func TestChosen(t *testing.T) {
	allow, yes := []string{"Allow", "Deny"}, []string{"Yes", "No"}
	for _, c := range []struct {
		answer  string
		buttons []string
		want    string
	}{
		// macOS gives the name of the button, Windows and Linux Yes or No.
		{"Allow", allow, "Allow"}, {"Deny", allow, "Deny"},
		{"Yes", allow, "Allow"}, {"No", allow, "Deny"},
		{"Yes", yes, "Yes"}, {"No", yes, "No"},
		// Closed without an answer, or something went wrong.
		{"", allow, "Deny"}, {"Error", allow, "Deny"}, {"", yes, "No"},
	} {
		if got := chosen(c.answer, c.buttons); got != c.want {
			t.Errorf("%q of %v: %q, not %q", c.answer, c.buttons, got, c.want)
		}
	}
}
