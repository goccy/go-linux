package bindspec

import (
	"slices"
	"testing"
)

type split struct {
	host string
	rest []string
	ok   bool
}

func testSplit(t *testing.T, cases map[string]split) {
	t.Helper()
	for spec, want := range cases {
		host, rest, ok := Split(spec)
		if host != want.host || !slices.Equal(rest, want.rest) || ok != want.ok {
			t.Errorf("Split(%q) = %q, %q, %v; want %q, %q, %v", spec, host, rest, ok, want.host, want.rest, want.ok)
		}
	}
}

// A path of a POSIX host has no colon of its own: the first one ends
// it, on every host.
func TestSplitAtTheFirstColon(t *testing.T) {
	testSplit(t, map[string]split{
		"/h:/g":            {"/h", []string{"/g"}, true},
		"/h:/g:ro":         {"/h", []string{"/g", "ro"}, true},
		"/h:/g:/x":         {"/h", []string{"/g", "/x"}, true},
		"./h:/g":           {"./h", []string{"/g"}, true},
		"a-volume:/g":      {"a-volume", []string{"/g"}, true},
		":/g":              {"", []string{"/g"}, true},
		"/h:":              {"/h", []string{""}, true},
		"only-one-part":    {"", nil, false},
		"/h/with space:/g": {"/h/with space", []string{"/g"}, true},
	})
}
