package store

import "testing"

// Everywhere sees every engagement, SightOf those named, and a Sight that
// nobody set none.
func TestSight(t *testing.T) {
	var unset Sight
	for _, c := range []struct {
		name             string
		v                Sight
		acme, beta       bool
		everything, made bool
	}{
		{"unset", unset, false, false, false, false},
		{"no team", SightOf(), false, false, false, true},
		{"one", SightOf("acme"), true, false, false, true},
		{"everywhere", Everywhere(), true, true, true, true},
	} {
		if c.v.Has("acme") != c.acme || c.v.Has("beta") != c.beta || c.v.All() != c.everything || c.v.Set() != c.made {
			t.Errorf("%s: %+v", c.name, c.v)
		}
	}
}
