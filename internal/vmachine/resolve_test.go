package vmachine

import (
	"context"
	"net/http"
	"testing"
	"time"
)

func TestResolveAll(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	for _, d := range Distros {
		for _, arch := range d.Arches {
			for _, cloud := range []bool{false, true} {
				if cloud && !d.Auto {
					continue
				}
				src, err := Resolve(ctx, d.ID, arch, cloud)
				if err != nil {
					t.Errorf("%s %s cloud=%v: %v", d.ID, arch, cloud, err)
					continue
				}
				req, _ := http.NewRequestWithContext(ctx, http.MethodHead, src.URL, nil)
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Errorf("%s %s: %v", d.ID, arch, err)
					continue
				}
				resp.Body.Close()
				t.Logf("%s %s cloud=%v %d %s sha=%v", d.ID, arch, cloud, resp.StatusCode, src.File, src.SHA != "")
				if resp.StatusCode != 200 {
					t.Errorf("%s %s: %s gives %d", d.ID, arch, src.URL, resp.StatusCode)
				}
			}
		}
	}
}
