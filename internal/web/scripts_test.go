package web

import (
	"regexp"
	"testing"
)

// No name is declared twice at the top level of the page's scripts. They share
// one scope, so of two declarations one is in the other's place, without an
// error until the lost one is used.
func TestScriptNamesOnce(t *testing.T) {
	fn := regexp.MustCompile(`(?m)^(?:async )?function (\w+)`)
	vars := regexp.MustCompile(`(?m)^(?:var|let|const) (.*)$`)
	name := regexp.MustCompile(`(?:^|, )(\w+)(?: =|,|;|$)`)
	in := map[string]string{}
	for _, file := range []string{"app.js", "keys.js", "sse.js", "upload.js"} {
		js := script(t, file)
		var names []string
		for _, m := range fn.FindAllStringSubmatch(js, -1) {
			names = append(names, m[1])
		}
		for _, line := range vars.FindAllStringSubmatch(js, -1) {
			for _, m := range name.FindAllStringSubmatch(line[1], -1) {
				names = append(names, m[1])
			}
		}
		if len(names) == 0 && file != "sse.js" { // sse.js is one function without a name
			t.Errorf("%s: no names found", file)
		}
		for _, n := range names {
			if was, ok := in[n]; ok {
				t.Errorf("%s is declared in %s and in %s", n, was, file)
			}
			in[n] = file
		}
	}
}
