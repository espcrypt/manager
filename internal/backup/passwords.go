package backup

import (
	"strings"
)

func passwordAAD(i int) string { return "PWE1" + string([]byte{byte(i >> 8), byte(i)}) }

func ResealPasswords(joined string, from, to []byte) (string, error) {
	parts := strings.Split(joined, ",")
	out := make([]string, len(parts))
	for i, part := range parts {
		sealed, err := Reseal(part, passwordAAD(i), from, to)
		if err != nil {
			return "", err
		}
		out[i] = sealed
	}
	return strings.Join(out, ","), nil
}
