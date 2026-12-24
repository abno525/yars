// Package wstg is the list of tests of the OWASP Web Security Testing Guide:
// their IDs and names, by chapter. The list, list.yaml, is not under YARS's
// licence but under its own (LICENSE.txt, NOTICE).
package wstg

import (
	_ "embed"
	"sync"

	"gopkg.in/yaml.v3"
)

// Version is the release of the guide that the list is from.
const Version = "4.2"

// Credit names the guide, its release and its licence: wherever the list is
// shown or printed, this line is too.
const Credit = "OWASP Web Security Testing Guide " + Version + " · CC BY-SA 4.0"

// Test is one test of the guide.
type Test struct {
	ID   string `yaml:"id"`
	Name string `yaml:"name"`
}

// Chapter is one chapter with its tests, in the guide's order. Key is the
// middle of their IDs: INPV of WSTG-INPV-01.
type Chapter struct {
	Key   string `yaml:"key"`
	Name  string `yaml:"name"`
	Tests []Test `yaml:"tests"`
}

//go:embed list.yaml
var listYAML []byte

// chapters is list.yaml, read once. One that does not read, or is of another
// release, is a broken build: TestList reads it.
var chapters = sync.OnceValue(func() []Chapter {
	var l struct {
		WSTG     string    `yaml:"wstg"`
		Chapters []Chapter `yaml:"chapters"`
	}
	if err := yaml.Unmarshal(listYAML, &l); err != nil {
		panic("wstg: list.yaml: " + err.Error())
	}
	if l.WSTG != Version {
		panic("wstg: list.yaml is of release " + l.WSTG)
	}
	return l.Chapters
})

var known = sync.OnceValue(func() map[string]bool {
	ids := map[string]bool{}
	for _, c := range chapters() {
		for _, t := range c.Tests {
			ids[t.ID] = true
		}
	}
	return ids
})

// Chapters are the guide's chapters in its order. They are shared: the caller
// changes nothing in them.
func Chapters() []Chapter { return chapters() }

// Known reports whether the guide has a test with this ID.
func Known(id string) bool { return known()[id] }
