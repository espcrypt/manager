package backup

import "testing"

func TestDescribeKinds(t *testing.T) {
	cases := map[string]string{
		`{"kind":"ssh","comment":"laptop"}`:   "ssh",
		`{"app":"TOTP","label":"mail"}`:       "slot",
		`{"app":"APIKEY","label":"api"}`:      "key",
		`{"app":"SERVER","label":"Home NAS"}`: "server",
		`{"id":7,"label":"Media"}`:            "keyfile",
	}
	for raw, want := range cases {
		if kind, _ := Describe([]byte(raw)); kind != want {
			t.Errorf("%s: kind %q, want %q", raw, kind, want)
		}
	}
	if _, label := Describe([]byte(`{"app":"SERVER","label":"Home NAS"}`)); label != "Home NAS" {
		t.Errorf("label %q", label)
	}
}
