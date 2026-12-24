package app

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"espcrypt/internal/webext"
)

// What the store said on 24 December 2026, for an extension it has and for one
// that still waits for its review.
func TestInStore(t *testing.T) {
	const answer = `<?xml version="1.0" encoding="UTF-8"?><gupdate xmlns="http://www.google.com/update2/response" protocol="2.0" server="prod"><daystart elapsed_days="7297" elapsed_seconds="21813"/>%s</gupdate>`
	for name, c := range map[string]struct {
		code int
		body string
		want bool
	}{
		"published":      {200, fmt.Sprintf(answer, `<app appid="`+webext.StoreID+`" cohort="1::" cohortname="" status="ok"><updatecheck status="noupdate"/></app>`), true},
		"in review":      {200, fmt.Sprintf(answer, `<app appid="`+webext.StoreID+`" status="error-unknownApplication"/>`), false},
		"another":        {200, fmt.Sprintf(answer, `<app appid="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" status="ok"/>`), false},
		"something else": {200, "<html>sorry", false},
		"error":          {500, "", false},
	} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(c.code); fmt.Fprint(w, c.body) }))
		if got := inStore(context.Background(), s.URL); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
		s.Close()
	}
	if inStore(context.Background(), "http://127.0.0.1:1") {
		t.Error("no network")
	}
}
