package finding

import (
	"regexp"
	"slices"
	"strings"
)

// Placeholders are the names a template may write between {{ and }}. Any other
// text in such brackets is text, {{ host }} with its spaces too.
var Placeholders = []string{"host", "url", "client", "engagement", "title"}

var placeholderRe = regexp.MustCompile(`\{\{(` + strings.Join(Placeholders, "|") + `)\}\}`)

// Fill replaces the placeholders of text that have a value. A value is not
// filled itself.
func Fill(text string, values map[string]string) string {
	var pairs []string
	for _, name := range Placeholders {
		if v := values[name]; v != "" {
			pairs = append(pairs, "{{"+name+"}}", v)
		}
	}
	if len(pairs) == 0 {
		return text
	}
	return strings.NewReplacer(pairs...).Replace(text)
}

// Unfilled lists the names of the placeholders text still has, each once, in
// its order.
func Unfilled(text string) []string {
	var out []string
	for _, m := range placeholderRe.FindAllStringSubmatch(text, -1) {
		if !slices.Contains(out, m[1]) {
			out = append(out, m[1])
		}
	}
	return out
}
