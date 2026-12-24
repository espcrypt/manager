//go:build !windows

package desktop

type fast struct{}

type Area struct {
	X     float64 `json:"x"`
	Y     float64 `json:"y"`
	W     float64 `json:"w"`
	H     float64 `json:"h"`
	Scale float64 `json:"scale"`
}

func (s *Screen) FastPicture(Area) bool { return false }

func (s *Screen) ShowThrough(Area, float64) {}
