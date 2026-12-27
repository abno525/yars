package backup

import (
	"errors"
	"maps"
	"slices"
	"strings"
	"unicode"
)

// A backup's git folders come from a ZIP anyone with the admin flag can
// upload, and git runs programs its folder names: hooks, and config keys
// such as core.fsmonitor, core.hooksPath, include.path and filter drivers.
// A restore therefore takes no hook and none of those files, and writes each
// config again from the settings below.

// gitConfigValues are the config settings a restore keeps, each with the
// values it may have: what makes the repository readable as it was written.
var gitConfigValues = map[string][]string{
	"core.repositoryformatversion": {"0", "1"},
	"core.filemode":                {"true", "false"},
	"core.bare":                    {"true", "false"},
	"core.logallrefupdates":        {"true", "false", "always"},
	"extensions.objectformat":      {"sha1", "sha256"},
	"extensions.refstorage":        {"files", "reftable"},
}

// gitConfigOrder is the order the kept settings are written in.
var gitConfigOrder = []string{"core.repositoryformatversion", "core.filemode", "core.bare", "core.logallrefupdates", "extensions.objectformat", "extensions.refstorage"}

// gitConfigKeys are the names of the kept settings.
var gitConfigKeys = func() map[string]bool {
	m := map[string]bool{}
	for k := range gitConfigValues {
		m[k] = true
	}
	return m
}()

// cleanGitConfig returns a git config that holds only the kept settings of
// b, read from plain "key = value" lines under a plain [section] line. Any
// other line, section or value is left out; git never reads b itself.
func cleanGitConfig(b []byte) []byte {
	got := map[string]string{}
	section := ""
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			section = ""
			if name, ok := strings.CutSuffix(line[1:], "]"); ok {
				section = strings.ToLower(name)
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || section == "" {
			continue
		}
		key := section + "." + strings.ToLower(strings.TrimSpace(k))
		if v = strings.ToLower(strings.TrimSpace(v)); slices.Contains(gitConfigValues[key], v) {
			got[key] = v
		}
	}
	if _, ok := got["core.repositoryformatversion"]; !ok {
		got["core.repositoryformatversion"] = "0"
	}
	// an extension is read only at version 1
	if got["extensions.objectformat"] != "" || got["extensions.refstorage"] != "" {
		got["core.repositoryformatversion"] = "1"
	}
	var out strings.Builder
	section = ""
	for _, key := range gitConfigOrder {
		v, ok := got[key]
		if !ok {
			continue
		}
		sec, name, _ := strings.Cut(key, ".")
		if sec != section {
			section = sec
			out.WriteString("[" + sec + "]\n")
		}
		out.WriteString("\t" + name + " = " + v + "\n")
	}
	return []byte(out.String())
}

// gitPart returns the path of name inside a git folder (segments after a
// ".git" one), as the ZIP spells it, and whether name is in one; the ".git"
// entry itself has none. Restore refuses every other spelling of .git
// (gitAlias) first.
func gitPart(name string) ([]string, bool) {
	segs := strings.Split(strings.TrimSuffix(name, "/"), "/")
	i := slices.Index(segs, ".git")
	if i < 0 {
		return nil, false
	}
	return segs[i+1:], true
}

// gitConfigFile reports whether the inner path part of a git-folder entry
// names its config.
func gitConfigFile(part []string) bool {
	return len(part) == 1 && fold(part[0]) == "config"
}

// fullFolds are the foldings of Unicode's full case folding that give ASCII
// letters: APFS and Linux casefold folders read the ligature U+FB01 as fi
// and ß as ss.
var fullFolds = strings.NewReplacer("\U000000DF", "ss", "\U00001E9E", "ss", "\U0000FB00", "ff", "\U0000FB01", "fi", "\U0000FB02", "fl",
	"\U0000FB03", "ffi", "\U0000FB04", "ffl", "\U0000FB05", "st", "\U0000FB06", "st")

// fold is the path segment seg as a case-insensitive file system (APFS,
// HFS+, NTFS) may read it, in lower case: Windows drops dots and spaces at
// the end of a name, and NTFS takes what follows a colon as a stream of the
// file before it. A letter outside ASCII counts as the ASCII ones it folds
// to (ſ as s, the Kelvin sign as k, a ligature as its letters, ß as ss, and
// ı as i, which NTFS reads as I); any other is left out, as HFS+ skips
// U+200C and its kin. A name such a file system opens as one of git's folds
// to that name, and so do a few it does not. Inside a git folder a restore
// does not count on it alone (gitDropped).
func fold(seg string) string {
	seg, _, _ = strings.Cut(seg, ":")
	seg = fullFolds.Replace(seg)
	seg = strings.Map(func(r rune) rune {
		if r <= unicode.MaxASCII {
			return unicode.ToLower(r)
		}
		if r == 'ı' {
			return 'i'
		}
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f <= unicode.MaxASCII {
				return unicode.ToLower(f)
			}
		}
		return -1
	}, seg)
	return strings.TrimRight(seg, ". ")
}

// gitAlias reports a path segment other than .git that macOS or Windows may
// open as the .git folder beside it: .git in another case (.GIT), with dots
// or spaces after it, with an NTFS stream (.git::$INDEX_ALLOCATION), or an
// NTFS short name (GIT~1).
func gitAlias(seg string) bool {
	if seg == ".git" {
		return false
	}
	f := fold(seg)
	stem, _ := shortName(f)
	return f == ".git" || stem == "git"
}

// shortName reports whether a path segment, as fold reads it, has the form of
// an NTFS short name (engage~1), and returns what stands before the ~.
func shortName(seg string) (stem string, ok bool) {
	i := strings.LastIndexByte(seg, '~')
	if i < 0 || i == len(seg)-1 || strings.Trim(seg[i+1:], "0123456789") != "" {
		return "", false
	}
	return seg[:i], true
}

// gitLayout notes where a ZIP's entries would make git find a repository.
// The clean-up of a restore covers what is under a .git folder, so that
// must be the only place git finds one. When a .git folder is no
// repository, git takes the folder it runs in as the git folder if that
// holds HEAD, objects and refs, with the config and the hooks beside them,
// and looks in the folders above otherwise. YARS runs git in the data folder
// and in engagements/<id>, so those two and engagements are where git looks
// (gitLooksIn). Anywhere else the three names are data: attachments, scripts
// and evidence can have them. The short name of the engagements folder is read
// as that folder, and one of an engagement as each engagement: Windows opens
// them so.
type gitLayout struct {
	dotGit map[string]bool            // .git folders, by path
	head   map[string]bool            // those that hold a file HEAD
	bare   map[string]map[string]bool // where git looks: folder -> which of head, objects, refs it holds, both as fold reads them
}

// gitLooksIn reports whether git, run where YARS runs it, may look for a
// repository in the folder with these path segments (as fold reads them).
func gitLooksIn(folder []string) bool {
	return len(folder) == 0 || len(folder) <= 2 && folder[0] == "engagements"
}

// note records the ZIP entry name (dir: a folder).
func (l *gitLayout) note(name string, dir bool) {
	if l.dotGit == nil {
		l.dotGit, l.head, l.bare = map[string]bool{}, map[string]bool{}, map[string]map[string]bool{}
	}
	segs := strings.Split(strings.TrimSuffix(name, "/"), "/")
	if i := slices.Index(segs, ".git"); i >= 0 {
		p := strings.Join(segs[:i+1], "/")
		l.dotGit[p] = true
		if len(segs) == i+2 && segs[i+1] == "HEAD" && !dir {
			l.head[p] = true
		}
		return
	}
	// as a case-insensitive file system reads them: there REFS is refs,
	// and Engagements/acme the folder engagements/acme
	folded := make([]string, len(segs))
	for i, seg := range segs {
		folded[i] = fold(seg)
	}
	// any short name: engagements gets another one than ENGAGE~1 when several
	// names begin alike
	if _, short := shortName(folded[0]); short {
		folded[0] = "engagements"
	}
	for i, seg := range folded {
		if !gitLooksIn(folded[:i]) {
			break
		}
		if seg != "head" && seg != "objects" && seg != "refs" {
			continue
		}
		// HEAD is a file to git: an engagement with this ID is none
		if seg == "head" && (dir || i < len(folded)-1) {
			continue
		}
		d := strings.Join(folded[:i], "/")
		if l.bare[d] == nil {
			l.bare[d] = map[string]bool{}
		}
		l.bare[d][seg] = true
	}
}

// refuse is why the ZIP is not restored: a .git folder without HEAD, or a
// folder outside .git where git looks and that it would take as a git folder.
// The first by name, so the message is the same each time.
func (l *gitLayout) refuse() error {
	var bad []string
	for p := range l.dotGit {
		if !l.head[p] {
			bad = append(bad, p+": holds no HEAD; it is not a repository")
		}
	}
	short := map[string]bool{} // what is in engagements under a short name
	for d, has := range l.bare {
		if _, ok := shortName(d); ok {
			maps.Copy(short, has)
		}
	}
	for d, has := range l.bare {
		if strings.HasPrefix(d, "engagements/") {
			maps.Copy(has, short)
		}
		if len(has) == 3 {
			if d == "" {
				d = "the data folder"
			}
			bad = append(bad, d+": a git folder outside .git")
		}
	}
	if len(bad) == 0 {
		return nil
	}
	slices.Sort(bad)
	return errors.New(bad[0])
}

// gitDropped reports whether a restore leaves the git-folder file with the
// inner path part out: hooks, and what makes git read settings, objects or a
// git folder from elsewhere, known by the names fold reads. So is a name
// outside ASCII directly in the git folder or in its info and objects
// folders, where git writes none: a file system may open it as one of git's
// in a way fold does not know. Only refs and logs hold such names, of
// branches and tags.
func gitDropped(part []string) bool {
	if len(part) == 0 {
		return false
	}
	folded := make([]string, len(part))
	for i, s := range part {
		folded[i] = fold(s)
	}
	if !ascii(part[0]) || (folded[0] == "info" || folded[0] == "objects") && !ascii(strings.Join(part[1:], "")) {
		return true
	}
	switch folded[0] {
	case "hooks", "worktrees", "modules":
		return true
	}
	switch strings.Join(folded, "/") {
	case "config.worktree", "commondir", "info/attributes", "objects/info/alternates":
		return true
	}
	return false
}

// ascii reports whether s holds ASCII characters only.
func ascii(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] > unicode.MaxASCII {
			return false
		}
	}
	return true
}
