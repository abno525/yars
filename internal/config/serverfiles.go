package config

import "strings"

// ServerFiles are what the server keeps in .yars and never puts into git: the
// database with what lies beside it, the account and token files from before
// the database, the key of the stored secrets, and the folders of evidence,
// issued reports, clone views and a backup's working copies. They are written
// as lines of the main repository's .gitignore, which is made of them; a push
// and a change of the settings refuse them by ServerFile. What the server
// keeps there from now on needs its line here, or every clone may get it.
var ServerFiles = []string{
	".yars/yars.db*",
	".yars/users.yaml",
	".yars/tokens.yaml",
	".yars/secret.key",
	".yars/evidence/",
	".yars/issued/",
	".yars/views/",
	".yars/work/",
}

// ServerFile is the line of ServerFiles that covers p, a path in the main
// repository, or "" when p may be in git. Case does not count: a file system
// may take .yars/Users.yaml for .yars/users.yaml.
func ServerFile(p string) string {
	p = strings.ToLower(p)
	for _, line := range ServerFiles {
		if name, ok := strings.CutSuffix(line, "*"); ok {
			if strings.HasPrefix(p, name) {
				return line
			}
		} else if folder, ok := strings.CutSuffix(line, "/"); p == folder || ok && strings.HasPrefix(p, line) {
			return line
		}
	}
	return ""
}
