package cvss

// Stub40 opens CVSS 4.0 with a made-up score, for tests: the table is not in
// this build yet. It gives back what closes it again.
func Stub40(score func(Vector) float64) (restore func()) {
	was := score40
	score40 = score
	return func() { score40 = was }
}
