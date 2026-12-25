package config

import "testing"

// Each line of ServerFiles covers what git takes it for, in any case, and
// nothing beside it.
func TestServerFile(t *testing.T) {
	for p, want := range map[string]string{
		".yars/yars.db":             ".yars/yars.db*",
		".yars/yars.db-wal":         ".yars/yars.db*",
		".yars/yars.db.before-v56":  ".yars/yars.db*",
		".yars/users.yaml":          ".yars/users.yaml",
		".yars/Users.YAML":          ".yars/users.yaml",
		".yars/tokens.yaml":         ".yars/tokens.yaml",
		".yars/secret.key":          ".yars/secret.key",
		".yars/evidence":            ".yars/evidence/", // a file or a link in the folder's place
		".yars/evidence/acme/0a1b":  ".yars/evidence/",
		".yars/issued/acme/1.0.pdf": ".yars/issued/",
		".yars/Views/x":             ".yars/views/",
		".yars/work/x/yars.db":      ".yars/work/",

		".yars/config.yaml":          "",
		".yars/users.yaml.md":        "",
		".yars/works.yaml":           "",
		".yars/templates/yars.db.md": "",
		"yars.db":                    "",
		"engagements/users.yaml":     "",
		".yars":                      "",
		"":                           "",
	} {
		if got := ServerFile(p); got != want {
			t.Errorf("%q: %q, want %q", p, got, want)
		}
	}
}
