package store

// Sight is the engagements somebody may see. The zero Sight sees none, so a
// caller that forgets to ask shows too little, never too much.
type Sight struct {
	all  bool
	engs map[string]bool
}

// Everywhere sees every engagement: for a director, and for what counts over
// all of them and names none.
func Everywhere() Sight { return Sight{all: true} }

// SightOf sees the engagements engs.
func SightOf(engs ...string) Sight {
	m := make(map[string]bool, len(engs))
	for _, e := range engs {
		m[e] = true
	}
	return Sight{engs: m}
}

// Has reports whether eng is seen.
func (v Sight) Has(eng string) bool { return v.all || v.engs[eng] }

// All reports whether every engagement is seen.
func (v Sight) All() bool { return v.all }

// Set reports whether somebody made v; the zero Sight is not.
func (v Sight) Set() bool { return v.all || v.engs != nil }
