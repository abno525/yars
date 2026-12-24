package docs

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/export"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/logs"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
	"github.com/abno525/yars/internal/wstg"
)

// The binary carries the pages of Pages and no other file of docs/: a
// planning note or an operator's page beside them is not compiled in.
func TestOnlyTheNamedPagesAreEmbedded(t *testing.T) {
	ents, err := fs.ReadDir(FS, ".")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range ents {
		if e.IsDir() {
			t.Errorf("a folder is embedded: %s", e.Name())
		}
		got = append(got, e.Name())
	}
	var want []string
	for _, p := range Pages {
		want = append(want, p+".md")
		if s, err := Page(p); err != nil || s == "" {
			t.Errorf("Page(%q): %v", p, err)
		}
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("embedded %v, want %v", got, want)
	}
	for _, p := range []string{"open-decisions-2026-11-07", "deploy", "known-limits"} {
		if _, err := Page(p); err == nil {
			t.Errorf("%s.md is embedded", p)
		}
	}
}

// The limits page states limits: no planning file, milestone, decision
// number or commit of the project's history.
func TestKnownLimitsArePlain(t *testing.T) {
	b, err := os.ReadFile("known-limits.md")
	if err != nil {
		t.Fatal(err)
	}
	g := string(b)
	for _, bad := range []string{"superpowers", "M34", "M30", "M10", "M6", "Q25", "aca92e8", "Decided", "backlog", "chat.jsonl", "DeepSeek"} {
		if strings.Contains(g, bad) {
			t.Errorf("the limits page names %q", bad)
		}
	}
	for _, want := range []string{"## Checks and rules", "## Simple workflow", "AI rules skipped: no AI provider configured",
		"| A Check has no time limit of its own |",
		// as the rules guide has it: a push runs scripts and no AI rule, and
		// only `yars lint --all` runs either
		"| A git push and `yars lint --all` run every script each time, and `yars lint --all` sends the text to the AI provider each time |"} {
		if !strings.Contains(g, want) {
			t.Errorf("the limits page lacks %q", want)
		}
	}
	for _, bad := range []string{"`yars lint` run scripts", "push hook"} {
		if strings.Contains(g, bad) {
			t.Errorf("the limits page says %q: a push runs no AI rule and the plain yars lint no script", bad)
		}
	}
}

// The rules guide covers every kind of rule: what the plain `yars lint`
// leaves out, the time one check has, how a pattern is anchored, who may
// dismiss, and each way a rule or its file can fail.
func TestRulesGuideCoversEveryKind(t *testing.T) {
	g, err := Page("rules")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(g, "# Rules\n") {
		t.Errorf("the title: %.30q", g)
	}
	for _, want := range []string{
		"`yars lint` runs the pattern and built-in rules", "`yars lint --all`", "90 s", "the rules as they are now",
		"`(?m)`", "Code blocks and tables are matched", "skips a part with no text",
		"`exclude: code`", "Skip code box", "a fence that is never closed", "unknown exclude",
		"## Dismissing a result", "the reviewer role", "that rule, that place and that quote",
		"each script and each AI rule 90 s for itself", "fails alone", "90 s for all their scripts and AI questions together",
		"is renamed in the rule targets too", "A name inside a script or an AI instruction is not changed",
		"**Check stale**", "100 at most per press", "only because the rules changed",
		"covers the matches that were there when it was made", "opens the result again", "Covers · By",
		"An error on your own finding: another reviewer or a director dismisses it", "A dismissal needs a reason", "a row in the audit log",
		"not executable", "64 KB", "even when the script exits 0",
		"does not compile", "unknown check", "unknown target", "is not a configured section name",
		"AI rules skipped: no AI provider configured", "AI checks failed",
	} {
		if !strings.Contains(g, want) {
			t.Errorf("the guide lacks %q", want)
		}
	}
	// the plain lint is not listed where scripts run
	if i := strings.Index(g, "| Runs |"); i < 0 || strings.Contains(g[i:i+strings.Index(g[i:], "\n")], "`yars lint` ·") {
		t.Error("the Runs row lists the plain yars lint")
	}
}

// The templates guide says how to make a template from scratch, what Save
// as template can leave out, what a new finding takes (and never takes),
// that every account may change templates on the website while a push to
// .yars/templates stays a director's, and that each save is a commit in the
// main repository with History.
func TestTemplatesGuide(t *testing.T) {
	g, err := Page("templates")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(g, "# Templates\n") {
		t.Errorf("the title: %.30q", g)
	}
	for _, want := range []string{
		"## Making a template", "press **New template**", "**Details**", "**Calculate**", "**All reasons**", "**Clear vector**",
		"the vector sets the severity", "no chat, no checks and no Comment",
		"## Save as template", "**More › Save as template**", "- **CVSS vector**: the vector and its reasons.",
		"## What a new finding takes", "- the sections;", "- the severity;", "- the CVSS vector with its reasons;", "- the Details rows.",
		"It never takes an id, an author, affected assets or attachments",
		"## Who may change templates", "On the website, every account may make, change and delete templates",
		"In git, only a director may push a change to `.yars/templates`",
		"## History", "one commit in the main repository", "`.yars/templates/<name>.md`", "`templates: save <name>`", "**History**",
		"`template_commit`", "Its page shows them above the title: `missing-hsts v2`", "`missing-hsts v2 → v3`", "**Used** is the number of findings",
		"## When a template changes", "replaces the whole section", "**Edited**", "**Use**", "the finding's author and directors",
		"turns yellow", "**Dismiss**",
		"## Placeholders", "`fill {{host}} in Impact`", "`a details row`", "under **Other**, and only a push can change it", "`{{ host }}`", "`template_fields`", "first affected asset",
	} {
		if !strings.Contains(g, want) {
			t.Errorf("the guide lacks %q", want)
		}
	}
	for _, name := range finding.Placeholders {
		if want := "\n| `{{" + name + "}}` | "; !strings.Contains(g, want) {
			t.Errorf("the guide lacks %q", want)
		}
	}
	for name, want := range map[string]string{"git.md": "| `--host <host>`, `--url <url>` | ", "mcp.md": "`template_fields`",
		"known-limits.md": "(templates.md#placeholders)", "../CHANGELOG.md": "(docs/templates.md#placeholders)"} {
		if b, err := os.ReadFile(name); err != nil || !strings.Contains(string(b), want) {
			t.Errorf("%s lacks %q: %v", name, want, err)
		}
	}
	// not the old rights, not the old raw field
	for _, bad := range []string{"reviewers and directors only", "CVSS vector field"} {
		if strings.Contains(g, bad) {
			t.Errorf("the guide says %q", bad)
		}
	}
}

// The imports guide says what is read of a file, what becomes of it, what a
// second import does, what is left out, and the limits as the code has them.
func TestImportsGuide(t *testing.T) {
	g, err := Page("imports")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(g, "# Imports\n") {
		t.Errorf("the title: %.30q", g)
	}
	for _, want := range []string{
		"`.nessus`", "on the first host", "**To drafts**", "There is no CVSS vector",
		"| File | 1 GB, sent within an hour |", "| Issues in a file | 5,000 |", "250,000 |", "| Assets of one draft | 5,000 |",
		"| One value in a file | 32 MB |", "| One tag with its attributes | 1 MB |", "| Tags inside each other | 64 levels |",
		"| Text of the assets of one draft | 512 KB |", "| The finding's file of one draft | 1 MB |", "`too much text in the assets`",
		fmt.Sprintf("Tick up to %d issues", store.MaxScanPick), "Export a larger scan in parts",
		"compliance audits", "credentials", "## Importing again", "No finding changes", "not in git",
		"## Burp", "Burp Suite", "`[REDACTED]`", "`Set-Cookie`", "are not masked", "Of bold and italic text only the words stay",
		"**One draft**", "**To team board**", "**Add assets**", "2 to 50 issues", "`too much text: take fewer issues`", "notifies nobody",
		"| Text of several issues in one draft | 500 KB |",
		"press **Skip**", "**Unskip**", "## Removing an import", "press **Remove**", "Only the newest import can be removed", "or a director",
		"## Nmap", "`-oX`", "`22/tcp ssh`", "`open|filtered`", "Every open port is an info issue", "(mcp.md)",
		"## Nuclei", "`-jsonl`", "## SARIF", "SARIF 2.1.0", "`security-severity`", "## CSV", "`unknown column: owner`",
		"`title`", "`severity`", "`host`", "`url`", "`port`", "`id`", "`description`", "`solution`", "`references`", "`evidence`",
		"## A template for an issue", "in every engagement", "the severity the draft gets", "(templates.md#placeholders)",
		"## In a retest", "**Not seen**", "You set the result", "| Lists and objects inside each other, in JSON | 64 levels |", "| One row of a CSV file | 32 MB |",
	} {
		if !strings.Contains(g, want) {
			t.Errorf("the guide lacks %q", want)
		}
	}
	for name, want := range map[string]string{"../README.md": "(docs/imports.md)", "../CHANGELOG.md": "(docs/imports.md)", "known-limits.md": "(imports.md#removing-an-import)"} {
		if b, err := os.ReadFile(name); err != nil || !strings.Contains(string(b), want) {
			t.Errorf("%s does not link to the guide: %v", name, err)
		}
	}
}

// The other pages agree with the code and with each other: the Go release,
// the data folder's path, what an unknown config key does, and where the
// Clone panel's command differs from the git guide's.
func TestDocsAgree(t *testing.T) {
	read := func(name string) string {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if r := read("../README.md"); !strings.Contains(r, "Needs Go 1.27.2 or later.") || !strings.Contains(r, "[Wiki](https://github.com/abno525/yars/wiki)") {
		t.Error("README: the Go release or the wiki link")
	}
	if m := read("mcp.md"); strings.Contains(m, "/srv/yars-data") || !strings.Contains(m, "yars token add --data /srv/yars alice") {
		t.Error("mcp.md does not use deploy.md's data folder")
	}
	if c := read("config.md"); strings.Contains(c, "is ignored") || !strings.Contains(c, "So is a key YARS does not know") ||
		!strings.Contains(c, "| `smtp.port` | number | 25 | 1 to 65535 |") {
		t.Error("config.md: what an unknown key does")
	}
	if g := read("git.md"); !strings.Contains(g, "The Clone panel clones into `yars`") {
		t.Error("git.md does not say where the Clone panel's folder name differs")
	}
	if d := read("deploy.md"); strings.Contains(d, "`docs/config.md`") || !strings.Contains(d, "[config.md](config.md)") {
		t.Error("deploy.md names config.md as text, not as a link")
	}
}

// The deploy guide makes the data folders private, hardens the unit without
// cutting off what the service writes, prunes backups, names the git it
// needs, and says what the admin flag and the simple workflow mean and how
// to take the data out.
func TestDeployGuideHardening(t *testing.T) {
	b, err := os.ReadFile("deploy.md")
	if err != nil {
		t.Fatal(err)
	}
	g := string(b)
	for _, want := range []string{
		"install -d -o yars -g yars -m 0700 /srv/yars\n", "install -d -o yars -g yars -m 0700 /srv/yars-restored\n",
		"NoNewPrivileges=yes", "ProtectSystem=strict", "ReadWritePaths=/srv/yars /var/lib/yars", "PrivateTmp=yes",
		"find /backups -name 'yars-*.zip*' -mtime +30 -delete", "another machine",
		// rev-parse knows --end-of-options (Repo.Ref) from git 2.30 on
		"git 2.30 or later", "git filter-branch",
		"can run commands on the server",
		// exporter scripts stay a director's (decision of 2026-11-25), so
		// the warning names directors, not only admins
		"any director can push an exporter script", "admins and directors can run commands",
		"the Team panel does not limit who sees an engagement",
		"## Uninstall", "yars backup --data /srv/yars --key --out",
		// the umask of 077 is the scripts' and pandoc's too, not only git's
		"rule scripts, script destinations and pandoc", "sets its own umask",
	} {
		if !strings.Contains(g, want) {
			t.Errorf("the deploy guide lacks %q", want)
		}
	}
}

// A retest shares the file of its evidence with the original on the server; a
// ZIP and a restored folder hold it once per engagement. The room the guide
// asks for, from the size of the data folder, counts it again.
func TestDeployGuideRetestEvidenceRoom(t *testing.T) {
	b, err := os.ReadFile("deploy.md")
	if err != nil {
		t.Fatal(err)
	}
	_, sec, _ := strings.Cut(string(b), "\n## Backup\n")
	sec, _, _ = strings.Cut(sec, "\n## ")
	for _, want := range []string{
		"A retest's evidence takes no room of its own on the server",
		"A backup and a restored folder hold it again for each retest",
		"about the size of the data folder, with each retest's evidence counted again, while the command runs",
	} {
		if !strings.Contains(sec, want) {
			t.Errorf("the Backup section lacks %q", want)
		}
	}
}

// YARS encrypts a few stored secrets and nothing else. The deploy guide says
// so, and names every place that holds clear text, the folder of --work
// among them; the git guide says it of a clone, the limits page of the rest.
func TestDeployGuideDiskEncryption(t *testing.T) {
	read := func(name string) string {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	g := read("deploy.md")
	_, sec, ok := strings.Cut(g, "\n## Disk encryption\n")
	if !ok {
		t.Fatal("no section Disk encryption")
	}
	sec, _, _ = strings.Cut(sec, "\n## ")
	for _, want := range []string{
		"their key is in the same data folder", "clear text on the disk", "Encrypt the disk.",
		"the folder it is in", "`/backups`", "`--work`", "`TMPDIR`", "swap", "`/etc/yars/env`",
		"LUKS", "the disk that holds the volume", "It does not protect a running server",
	} {
		if !strings.Contains(strings.ToLower(sec), strings.ToLower(want)) {
			t.Errorf("the section lacks %q", want)
		}
	}
	_, backup, _ := strings.Cut(g, "\n## Backup\n")
	backup, _, _ = strings.Cut(backup, "\n## ")
	for _, want := range []string{"`--work <dir>`", "not enough free space in <folder> or <work folder>"} {
		if !strings.Contains(backup, want) {
			t.Errorf("the Backup section lacks %q", want)
		}
	}
	if !strings.Contains(read("git.md"), "A clone is clear text on the pentester's machine. Encrypt that disk too") {
		t.Error("git.md does not say that a clone is clear text")
	}
	for _, name := range []string{"git.md", "known-limits.md"} {
		if !strings.Contains(read(name), "(deploy.md#disk-encryption)") {
			t.Errorf("%s does not link to the section", name)
		}
	}
	if !strings.Contains(read("../CHANGELOG.md"), "`yars backup --work <dir>`") {
		t.Error("the changelog lacks --work")
	}
}

// The deploy guide says plainly what a lost backup key means, how a key is
// made and used, and that YARS 1.0 cannot open an encrypted backup.
func TestDeployGuideLostKey(t *testing.T) {
	read := func(name string) string {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	_, sec, ok := strings.Cut(read("deploy.md"), "\n### Backup keys\n")
	if !ok {
		t.Fatal("no section Backup keys")
	}
	sec, _, _ = strings.Cut(sec, "\n### ")
	for _, want := range []string{
		"There is no passphrase and no way round a lost key.",
		"If all of them are lost, the backup is lost: nobody can open it, YARS and its makers included.",
		"If you put a passphrase on the key file yourself and lose it, that is the same loss.",
		"Keep two keys", "never on the server", "Keep an old key as long as a backup made with it.",
		"\nyars keygen --out backup-key.txt > backup-key.pub\n",
		"\nage -R backup-key.pub -o yars-2026-11-11.zip.age yars-2026-11-11.zip\n",
		"\nyars restore --from yars-2026-11-11.zip.age --backup-key backup-key.txt --data yars-restored\n",
		"the backup is cut short or changed", "Leave `-a` out", "1.3 or later",
		// a damaged header reads as a wrong key, a damaged first line as no
		// encrypted file (TestRestoreCommandSealedMessages)
		"`no key in <file> opens this backup, or its header is damaged`", "`zip: not a valid zip file`",
		"try another copy of the backup",
		// a second run empties backup-key.pub before yars refuses
		"The public key is in `backup-key.txt` too, after `# public key:`",
	} {
		if !strings.Contains(sec, want) {
			t.Errorf("the section lacks %q", want)
		}
	}
	// the crontab's clean-up finds a backup under the name the section gives
	_, rest, _ := strings.Cut(read("deploy.md"), "find /backups -name '")
	pattern, _, _ := strings.Cut(rest, "'")
	for _, name := range []string{"yars-2026-11-11.zip", "yars-2026-11-11.zip.age"} {
		if ok, err := path.Match(pattern, name); !ok || err != nil {
			t.Errorf("the clean-up of old backups (%q) leaves %s: %v", pattern, name, err)
		}
	}
	if !strings.Contains(read("known-limits.md"), "| YARS 1.0 cannot restore an encrypted backup | Decrypt it first, then restore it with 1.0") {
		t.Error("known-limits.md lacks YARS 1.0 and encrypted backups")
	}
	for _, want := range []string{"`yars keygen`", "`yars restore --backup-key <file>`"} {
		if !strings.Contains(read("../CHANGELOG.md"), want) {
			t.Errorf("the changelog lacks %s", want)
		}
	}
}

// The deploy guide says how encrypted backups are turned on and proved, what
// turns them off, where the clear text is meanwhile and what a key that is
// taken out or a restore does not change; the limits page says what is not
// checked and not encrypted.
func TestDeployGuideBackupKeys(t *testing.T) {
	read := func(name string) string {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	g := read("deploy.md")
	section := func(from, to string) string {
		t.Helper()
		_, s, ok := strings.Cut(g, from)
		if !ok {
			t.Fatalf("no section %q", from)
		}
		s, _, _ = strings.Cut(s, to)
		return s
	}
	for name, c := range map[string]struct {
		sec   string
		wants []string
	}{
		"Backup": {section("\n## Backup\n", "\n### "), []string{
			"`yars-verify-*`", "`.yars/work`", "after 48 hours", "`not enough free space in <folder> or <work folder>`", "`yars-backup-<date>.zip.age`",
			"With `--work` in the folder of `--out` the backup disk holds clear text while the command runs",
			"a folder `yars-backup-*` with the copy of the database in clear text, also with backup keys",
		}},
		"Backup keys": {section("\n### Backup keys\n", "\n### "), []string{
			"Admin › System › Backup encryption", "one backup by hand", "`.zip.age`", "at the content and not at the name",
			"the next backup is plain", "without their key", "make a new one", "does not change backups made before",
			"`the backup keys do not read; save them again on Admin › System`", "A restore brings back the keys of that day",
			"A backup made before the keys were saved brings back a server without them",
			"The Restore panel of Admin › System opens an encrypted backup too", "The key is read into memory and is written nowhere.",
			"It does pass through the server", "a proxy that buffers uploads",
			// the panel's own words for the messages of yars restore
			"`wrong key, or the backup is damaged`", "`not a ZIP file`",
		}},
		"Restore drill": {section("\n### Restore drill\n", "\n## "), []string{
			"--backup-key", "**Backup key**", "room for the upload, for the plain ZIP of an encrypted backup and for the restored data",
			"a folder `yars-restore-*` there, with that copy in clear text",
		}},
		"Disk encryption": {section("\n## Disk encryption\n", "\n## "), []string{"`.yars/work`", "(#backup-keys)"}},
		"Upgrade": {section("\n## Upgrade\n", "\n## "), []string{"writes plain backups",
			// the way back needs a backup, and the old binary to restore it
			"\nsudo -u yars yars backup --data /srv/yars --out ", "1.0 must do the restore", "Everything since that backup is lost"}},
		"Docker":    {section("\nEvery command works this way", "\n## "), []string{"`--work`"}},
		"Uninstall": {section("\n## Uninstall\n", "\n## "), []string{"Open the final backup with the key before you remove the server."}},
	} {
		for _, want := range c.wants {
			if !strings.Contains(c.sec, want) {
				t.Errorf("%s lacks %q", name, want)
			}
		}
	}
	if strings.Contains(g, "`yars backup` writes a plain ZIP. You can encrypt it") {
		t.Error("the guide says that backups are plain, always")
	}
	if !strings.Contains(g, "| `backup downloaded` | a backup download from Admin › System; `encrypted` says") {
		t.Error("the log table lacks the attribute encrypted")
	}
	for _, want := range []string{
		"| `yars backup` checks an encrypted backup before it is encrypted |", "| A download of Admin › System is not checked |",
		"| YARS 1.0 does not know the backup keys |", "| The Full ZIP of an engagement is not encrypted |",
		"a folder `yars-backup-*` that a killed server left in `TMPDIR`",
		"| The Restore panel sends the secret key to the server |",
	} {
		if !strings.Contains(read("known-limits.md"), want) {
			t.Errorf("known-limits.md lacks %s", want)
		}
	}
	if !strings.Contains(read("../CHANGELOG.md"), "Admin › System › Backup encryption") {
		t.Error("the changelog lacks the encrypted backups")
	}
	if !strings.Contains(read("../CHANGELOG.md"), "Admin › System › Restore opens an encrypted backup") {
		t.Error("the changelog lacks the Restore panel's key")
	}
	if strings.Contains(g, "takes plain backups only") || strings.Contains(read("known-limits.md"), "does not open an encrypted backup") {
		t.Error("the docs say that the Restore panel takes plain backups only")
	}
}

// The build of a Full export has no time limit and answers nothing until it
// ends, so a proxy's read timeout is not sized from the other exports' 120
// seconds. Its ZIP can be larger than the engagement's evidence on the server.
func TestDeployGuideFullExport(t *testing.T) {
	b, err := os.ReadFile("deploy.md")
	if err != nil {
		t.Fatal(err)
	}
	g := string(b)
	for _, want := range []string{
		"The Confluence import ZIP and the other destinations are made in the request, up to 120 seconds.",
		"The Full export waits up to 120 seconds to start. Its build has no time limit, and the server answers nothing until it ends",
		"a push being checked and a Full export\n        # being built answer nothing for a while\n        proxy_read_timeout 1h;",
		"A file attached to several findings is in it once for each.",
	} {
		if !strings.Contains(g, want) {
			t.Errorf("the deploy guide lacks %q", want)
		}
	}
	if strings.Contains(g, "the ZIP downloads and the other destinations are made in the request") {
		t.Error("the deploy guide gives the Full export the limit of the other downloads")
	}
}

// Uninstalling copies the final backup out of the backup folder with a
// command, and the command that removes the data does not remove the
// backups with it: pasted in order, the blocks leave a copy. /etc/yars is
// optional, so its removal does not fail where it was never made.
func TestDeployGuideUninstallKeepsTheBackup(t *testing.T) {
	b, err := os.ReadFile("deploy.md")
	if err != nil {
		t.Fatal(err)
	}
	g := string(b)
	i := strings.Index(g, "\n## Uninstall\n")
	if i < 0 {
		t.Fatal("no Uninstall section")
	}
	sec := g[i:]
	out := strings.Index(sec, "--out /backups/yars-final.zip\n")
	cp := strings.Index(sec, "sudo install -m 0600 /backups/yars-final.zip /root/yars-final.zip\n")
	rm := strings.Index(sec, "sudo rm -r /srv/yars\n")
	last := strings.Index(sec, "sudo rm -r /backups\n")
	if out < 0 || cp < out || rm < cp || last < rm {
		t.Fatalf("the order is not backup (%d), copy (%d), remove the data (%d), remove the backups (%d)", out, cp, rm, last)
	}
	// the backups go in a block of their own, after a sentence in between
	if !strings.Contains(sec[rm:last], "```\n\n") || !strings.Contains(sec[rm:last], "another machine") {
		t.Error("the backup folder is removed in the same block as the data")
	}
	if !strings.Contains(sec, "sudo rm -rf /etc/yars\n") {
		t.Error("removing /etc/yars fails where it was never made")
	}
	for _, l := range strings.Split(sec, "\n") {
		if strings.Contains(l, " rm ") && strings.Contains(l, "/backups") && l != "sudo rm -r /backups" {
			t.Errorf("a removal names the backup folder among others: %s", l)
		}
	}
}

// logLine is one line of the service log as its handler writes it (text
// form), at a fixed time.
func logLine(t *testing.T, level slog.Level, msg string, args ...any) string {
	t.Helper()
	var buf bytes.Buffer
	r := slog.NewRecord(time.Date(2026, 11, 26, 14, 0, 3, 0, time.UTC), level, msg, 0)
	r.Add(args...)
	if err := logs.Handler(&buf, logs.Text, slog.LevelDebug).Handle(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	return strings.TrimSuffix(buf.String(), "\n")
}

// The deploy guide's Logs section says how to read the service log: where
// it goes, the journalctl commands, the levels and fields, what a line never
// holds, the request ID, the background lines, yars status and the debug
// switch. Its example lines are what the handler writes, not the free text
// of before; the config page and the bug template name the same things.
func TestDeployGuideLogs(t *testing.T) {
	read := func(name string) string {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	g := read("deploy.md")
	i := strings.Index(g, "\n## Logs\n")
	if i < 0 {
		t.Fatal("no Logs section")
	}
	sec := g[i+1:]
	if j := strings.Index(sec[3:], "\n## "); j >= 0 {
		sec = sec[:j+3]
	}
	for _, want := range []string{
		"journalctl -u yars -f", `journalctl -u yars --since "1 hour ago"`, "grep -E 'level=(WARN|ERROR)'", "grep req=4f2a9c1b",
		"YARS writes no log file", "`X-Request-ID`", "Request 4f2a9c1b",
		"| `error` |", "| `warn` |", "| `info` |", "| `debug` |",
		"| `req` |", "| `user` |", "| `token` |", "| `eng` |", "| `finding` |", "| `route` |", "| `status` |", "| `ms` |", "| `err` |",
		"never holds", "the setup code",
		"`check run finished`", "`ai call failed`", "`export finished`", "`webhook delivery failed; it is tried again`", "`notification email not sent`",
		"`push accepted`", "`push refused`", "| `scan imported` |", "| `scan refused` |", "| `evidence purged` |", "| `export: the order of the findings is not read` |",
		"| `the engagement is reopened, but its workflow.yaml is not removed` |", "| `the engagement is archived, but its workflow.yaml is not committed` |", "`backup downloaded`", "`retention: the daily prune finished`", "`lock: a long wait for a repository's lock`", "`yars serving`",
		"`check run dropped`", "`restore: an uploaded backup is restored into a new folder`", "`restore: an uploaded backup is refused`",
		"`tracker: the statuses were read`", "`tracker: the server's key was refused`", "`tracker: a status was not read`", "`tracker: the sent issues are not listed`", "`tracker: a status is not stored`",
		"`token notices: the daily run finished`", "`log: the debug level is switched on`", "`log: the debug level is switched off`",
		"`log: the debug level ended by itself`", "It needs `log.format: text`, the default.",
		"sudo -u yars yars status --data /srv/yars", "the last 200", "lost at a restart",
		"Debug level for 15 minutes", "`system.debug`",
		"`remote`", "`forwarded_for`", "ignoreip",
		// the example lines, as the handler writes them
		logLine(t, slog.LevelInfo, "request", "req", "4f2a9c1b", "method", "GET", "route", "GET /e/{eng}/f/{fid}", "status", 200, "ms", 12, "user", "alice", "eng", "acme", "finding", "F-002"),
		logLine(t, slog.LevelWarn, "login failed", "user", "alice", "remote", "127.0.0.1:53412", "forwarded_for", "203.0.113.9", "req", "7c1e0b3a"),
		logLine(t, slog.LevelWarn, "git login failed", "user", "alice", "remote", "127.0.0.1:53418", "forwarded_for", "203.0.113.9", "req", "0d5f9a21"),
		logLine(t, slog.LevelWarn, "login locked", "user", "alice", "until", "2026-11-26T14:15:00Z"),
	} {
		if !strings.Contains(sec, want) {
			t.Errorf("the Logs section lacks %q", want)
		}
	}
	for _, bad := range []string{`login failed: user "alice" from`, "forwarded-for", "The address after `from`"} {
		if strings.Contains(g, bad) {
			t.Errorf("the deploy guide still has the old log form: %q", bad)
		}
	}
	// the Health list names the two new panels and the switch as the page does
	if h := g[strings.Index(g, "\n## Health\n"):i]; !strings.Contains(h, "**Current state**") || !strings.Contains(h, "**Log**") {
		t.Error("the Health section does not name the Current state and Log panels")
	}
	if c := read("config.md"); !strings.Contains(c, "Admin › System can set `debug` for 15 minutes without a restart") {
		t.Error("config.md does not name the debug switch")
	}
	tpl := read("../.github/ISSUE_TEMPLATE/bug_report.md")
	for _, want := range []string{"journalctl -u yars | grep req=", "Request 4f2a9c1b", "Use made-up data", "usernames and engagement IDs"} {
		if !strings.Contains(tpl, want) {
			t.Errorf("the bug template lacks %q", want)
		}
	}
	// plain words: no item or decision numbers of the plan
	for name, text := range map[string]string{"deploy.md": g, "config.md": read("config.md"), "CHANGELOG.md": read("../CHANGELOG.md"), "bug_report.md": tpl} {
		for _, bad := range []string{"L.3", "L.5", "L.6", "L.7", "Q15", "Q16", "Q17", "Phase L", "pre1"} {
			if strings.Contains(text, bad) {
				t.Errorf("%s names %q", name, bad)
			}
		}
	}
	cl := read("../CHANGELOG.md")
	for _, want := range []string{"`yars status`", "Debug level for 15 minutes", "the last 200", "writes a line when it ends", "fail2ban"} {
		if !strings.Contains(cl, want) {
			t.Errorf("CHANGELOG lacks %q", want)
		}
	}
}

// The fail2ban patterns of the deploy guide take the address from the right
// place. A failed login's name comes first on its line and is the client's
// own text: a name that holds " remote=<another address>" must not choose
// the address that is banned. The patterns are run over lines the handler
// writes.
func TestDeployGuideFail2banPattern(t *testing.T) {
	b, err := os.ReadFile("deploy.md")
	if err != nil {
		t.Fatal(err)
	}
	var pats []*regexp.Regexp
	for _, l := range strings.Split(string(b), "\n") {
		src, ok := strings.CutPrefix(l, "failregex = ")
		if !ok {
			continue
		}
		// fail2ban's own parts: the journal's prefix, and the address it bans
		if !strings.HasPrefix(src, "^%(__prefix_line)s") || strings.Count(src, "<HOST>") != 1 {
			t.Fatalf("a failregex without the prefix or with no single <HOST>: %s", src)
		}
		src = strings.Replace(src, "%(__prefix_line)s", "", 1)
		src = strings.Replace(src, "<HOST>", `\[?(?P<host>[0-9a-fA-F:.]+?)\]?`, 1)
		re, err := regexp.Compile(src)
		if err != nil {
			t.Fatalf("%s: %v", src, err)
		}
		pats = append(pats, re)
	}
	if len(pats) != 2 {
		t.Fatalf("%d failregex lines in the deploy guide, want the direct one and the one behind a proxy", len(pats))
	}
	direct, proxied := pats[0], pats[1]
	host := func(re *regexp.Regexp, line string) string {
		m := re.FindStringSubmatch(line)
		if m == nil {
			return ""
		}
		return m[re.SubexpIndex("host")]
	}
	const real, other = "203.0.113.9", "198.51.100.7"
	names := []string{"alice", "x remote=" + other + ":1", "x remote=" + other + ":1 y", `x" remote=` + other + `:1 y`, `x\" remote=` + other + `:1 y`,
		`a" level=WARN msg="login failed" user=b remote=` + other + ":1 ", "x\nremote=" + other + ":1 ", "remote=" + other + ":1", "",
		"x forwarded_for=" + other + " y", `x" remote=127.0.0.1:1 forwarded_for=` + other + " "}
	for _, name := range names {
		for _, msg := range []string{"login failed", "git login failed"} {
			line := logLine(t, slog.LevelWarn, msg, "user", name, "remote", real+":4711", "req", "4f2a9c1b")
			if got := host(direct, line); got != real {
				t.Errorf("direct: name %q bans %q, want %q\n%s", name, got, real, line)
			}
			// behind a proxy that sets the header to the client's address
			line = logLine(t, slog.LevelWarn, msg, "user", name, "remote", "127.0.0.1:53412", "forwarded_for", real, "req", "4f2a9c1b")
			if got := host(proxied, line); got != real {
				t.Errorf("behind a proxy: name %q bans %q, want %q\n%s", name, got, real, line)
			}
			if got := host(direct, line); got != "127.0.0.1" {
				t.Errorf("direct, behind a proxy: name %q gives %q, want the proxy's own address\n%s", name, got, line)
			}
		}
	}
	// an IPv6 address
	if got := host(direct, logLine(t, slog.LevelWarn, "login failed", "user", "alice", "remote", "[2001:db8::1]:4711")); got != "2001:db8::1" {
		t.Errorf("IPv6: %q", got)
	}
	// a header a client sent and the proxy appended to is a list: not matched
	if got := host(proxied, logLine(t, slog.LevelWarn, "login failed", "user", "alice", "remote", "127.0.0.1:1", "forwarded_for", other+", "+real)); got != "" {
		t.Errorf("a forwarded list bans %q", got)
	}
	// other lines ban nobody
	for _, line := range []string{
		logLine(t, slog.LevelWarn, "login locked", "user", "alice", "until", "2026-11-26T14:15:00Z"),
		logLine(t, slog.LevelInfo, "request", "req", "4f2a9c1b", "method", "POST", "route", "POST /login", "status", 401, "ms", 80),
		logLine(t, slog.LevelInfo, "login failed", "user", "alice", "remote", real+":1"),
		logLine(t, slog.LevelWarn, "request failed", "err", `msg="login failed" user=alice remote=`+other+":1 "),
	} {
		if host(direct, line) != "" || host(proxied, line) != "" {
			t.Errorf("a line that is no failed login bans an address: %s", line)
		}
	}
}

// The deploy guide names the health probe: its address, its two answers,
// that it needs no login and says no reason, and where the reason is.
func TestDeployGuideHealthProbe(t *testing.T) {
	b, err := os.ReadFile("deploy.md")
	if err != nil {
		t.Fatal(err)
	}
	g := string(b)
	i := strings.Index(g, "\n### Health probe\n")
	if i < 0 || i < strings.Index(g, "\n## Health\n") || i > strings.Index(g, "\n## Logs\n") {
		t.Fatal("no Health probe part in the Health section")
	}
	for _, want := range []string{"`GET /healthz`", "It needs no login.", "| `200` and `ok` |", "| `503` and `unavailable` |",
		"no version, no counts, no reason", "`health check failed`", "`health check passes again`", "static files, health probes,"} {
		if !strings.Contains(g, want) {
			t.Errorf("the deploy guide lacks %q", want)
		}
	}
}

// The deploy guide lists the account commands of the shell, says that
// disable is the usual way and that a deleted name stays taken, and names
// the last-admin rule with the words the command prints.
func TestDeployGuideAccountCommands(t *testing.T) {
	b, err := os.ReadFile("deploy.md")
	if err != nil {
		t.Fatal(err)
	}
	g := string(b)
	for _, want := range []string{
		"sudo -u yars yars users --data /srv/yars", "sudo -u yars yars disable --data /srv/yars bob\n", "sudo -u yars yars enable --data /srv/yars bob\n",
		"sudo -u yars yars userdel --data /srv/yars bob\n", "These commands work while the server runs",
		"`yars disable` is the usual way to take access away", "its name stays taken",
		"One admin who can sign in always remains", "`bob is the last admin: the admin flag stays`",
		"`yars help` lists every command", "`yars --version` prints the same",
	} {
		if !strings.Contains(g, want) {
			t.Errorf("the deploy guide lacks %q", want)
		}
	}
	if r, err := os.ReadFile("../README.md"); err != nil || !strings.Contains(string(r), "| `yars help` |") || !strings.Contains(string(r), "| `yars users` |") {
		t.Error("the README's commands lack yars help or yars users")
	}
}

// The git release the deploy guide asks for is the one the start checks
// (gitrepo.MinVersion): the page and the check cannot drift apart. The
// guide says the start checks it, and the changelog names the refusal.
func TestDeployGuideGitVersionIsTheCheckedOne(t *testing.T) {
	read := func(name string) string {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	need := "git " + gitrepo.MinVersion() + " or later"
	d := read("deploy.md")
	for _, want := range []string{"**" + need + "**", "`yars serve` and `yars init` check the version first and do not start with an older git, or without git",
		"`git: the version does not read; the start goes on (YARS needs " + need + ")`"} {
		if !strings.Contains(d, want) {
			t.Errorf("the deploy guide lacks %q", want)
		}
	}
	if cl := read("../CHANGELOG.md"); !strings.Contains(cl, "`"+need+" is needed; this is git 2.25`") || !strings.Contains(cl, "`git is not on the PATH`") {
		t.Error("CHANGELOG does not name the refusal of an old git and of no git")
	}
}

// ciJob returns one job of the CI workflow: from its name to the next job's.
func ciJob(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("../.github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	y := string(b)
	i := strings.Index(y, "\n  "+name+":\n")
	if i < 0 {
		t.Fatalf("ci.yml has no job %s", name)
	}
	job := y[i+1:]
	for _, l := range strings.SplitAfter(job, "\n")[1:] {
		// the next job's name, or the comment above it, at the jobs' indent
		if strings.HasPrefix(l, "  ") && !strings.HasPrefix(l, "   ") {
			return job[:strings.Index(job, "\n"+l)+1]
		}
	}
	return job
}

// The vulnerability job builds with the newest Go release, not with go.mod's
// minimum: an advisory against the standard library of the minimum, fixed in
// a later patch release, does not turn master red. The deploy guide tells
// the operator to build with that release too.
func TestCIVulnJobUsesTheNewestGo(t *testing.T) {
	j := ciJob(t, "vuln")
	if !strings.Contains(j, "govulncheck@v") {
		t.Fatalf("the vuln job: %s", j)
	}
	if strings.Contains(j, "go-version-file") || !strings.Contains(j, "go-version: stable\n") || !strings.Contains(j, "check-latest: true\n") {
		t.Errorf("the vuln job does not set up the newest Go release:\n%s", j)
	}
	// the other jobs keep go.mod's release
	for _, n := range []string{"test", "race"} {
		if !strings.Contains(ciJob(t, n), "go-version-file: go.mod\n") {
			t.Errorf("the %s job does not use go.mod's Go release", n)
		}
	}
	b, err := os.ReadFile("deploy.md")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "Build with the newest patch release") {
		t.Error("the deploy guide does not ask for the newest patch release")
	}
}

// The race job gives one package more than go test's ten minutes (the web
// package alone may need them under the detector), and the job more than
// its packages one after the other.
func TestCIRaceJobSetsItsTimeouts(t *testing.T) {
	j := ciJob(t, "race")
	if !strings.Contains(j, "run: go test -race -p 1 -timeout 45m ./internal/...\n") {
		t.Errorf("the race step has no timeout of its own:\n%s", j)
	}
	if !strings.Contains(j, "timeout-minutes: 120\n") {
		t.Errorf("the race job's own limit:\n%s", j)
	}
}

// go.mod names the module by the repository's address, and the README and
// the deploy guide install the command from that path: the documented
// `go install` works only while the two agree.
func TestInstallPathIsGoModsModule(t *testing.T) {
	read := func(name string) string {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	first, _, _ := strings.Cut(read("../go.mod"), "\n")
	if first != "module github.com/abno525/yars" {
		t.Fatalf("go.mod's first line: %q", first)
	}
	install := "go install " + strings.TrimPrefix(first, "module ") + "/cmd/yars@latest\n"
	if !strings.Contains(read("../README.md"), install) {
		t.Errorf("README lacks %q", install)
	}
	d := read("deploy.md")
	if !strings.Contains(d, strings.TrimSuffix(install, "\n")) {
		t.Errorf("the deploy guide lacks %q", install)
	}
	// a go install build has no git revision to show: it shows its release
	if strings.Contains(d, "it shows the git revision instead") || !strings.Contains(d, "Built in a clone without `-ldflags`, it shows the git revision; installed with `go install` without them, the release it installed, such as `v1.1.0`.") {
		t.Error("the deploy guide does not say what version a go install build shows")
	}
}

// NOTICE names every module of go.mod at go.mod's version, and no other:
// a dependency update that leaves NOTICE behind fails here.
func TestNoticeListsGoModsModules(t *testing.T) {
	read := func(name string) []string {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Split(string(b), "\n")
	}
	var mods []string
	in := false
	for _, l := range read("../go.mod") {
		f := strings.Fields(l)
		switch {
		case len(f) == 2 && f[0] == "require" && f[1] == "(":
			in = true
		case len(f) == 1 && f[0] == ")":
			in = false
		case len(f) >= 3 && f[0] == "require":
			mods = append(mods, f[1]+" "+f[2])
		case in && len(f) >= 2:
			mods = append(mods, f[0]+" "+f[1])
		}
	}
	if len(mods) == 0 {
		t.Fatal("no module read from go.mod")
	}
	var listed []string
	for _, l := range read("../NOTICE") {
		// a module line: "<host.tld/path> v<version>", at the start of the line
		f := strings.Fields(l)
		if len(f) == 2 && !strings.HasPrefix(l, " ") && strings.Contains(f[0], ".") && strings.Contains(f[0], "/") && strings.HasPrefix(f[1], "v") {
			listed = append(listed, l)
		}
	}
	for _, m := range mods {
		if !slices.Contains(listed, m) {
			t.Errorf("NOTICE lacks %q of go.mod", m)
		}
	}
	for _, l := range listed {
		if !slices.Contains(mods, l) {
			t.Errorf("NOTICE names %q, which go.mod does not", l)
		}
	}
}

// NOTICE names the version of the CWE list that is built in: a list made anew
// that leaves NOTICE behind fails here.
func TestNoticeNamesTheCWEList(t *testing.T) {
	list, err := os.ReadFile("../internal/refs/cwe.csv")
	if err != nil {
		t.Fatal(err)
	}
	first, _, _ := strings.Cut(string(list), "\n")
	version, ok := strings.CutPrefix(first, "# ")
	if !ok || !strings.HasPrefix(version, "CWE ") {
		t.Fatalf("the list begins with %q", first)
	}
	notice, err := os.ReadFile("../NOTICE")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(notice), "\n"+version+" (internal/refs/cwe.csv)\n") {
		t.Errorf("NOTICE does not name %q", version)
	}
}

// NOTICE credits the list of the Web Security Testing Guide as its licence
// asks: the guide with its version, the authors, the address, the licence and
// what was changed. The licence's text is where it says.
func TestNoticeNamesTheWSTGList(t *testing.T) {
	b, err := os.ReadFile("../NOTICE")
	if err != nil {
		t.Fatal(err)
	}
	_, entry, ok := strings.Cut(string(b), "\nOWASP Web Security Testing Guide "+wstg.Version+" (internal/wstg/list.yaml)\n")
	if !ok {
		t.Fatal("NOTICE does not name the list with its version")
	}
	entry, _, _ = strings.Cut(entry, "\n\n")
	for _, want := range []string{
		"The OWASP Foundation and the guide's contributors", "https://github.com/OWASP/wstg/tree/v" + wstg.Version, "Changed:", "WSTG-INPV-13",
		"Creative Commons Attribution-ShareAlike 4.0 International", "https://creativecommons.org/licenses/by-sa/4.0/", "Text: internal/wstg/LICENSE.txt",
	} {
		if !strings.Contains(entry, want) {
			t.Errorf("NOTICE lacks %q", want)
		}
	}
	text, err := os.ReadFile("../internal/wstg/LICENSE.txt")
	if err != nil || !strings.HasPrefix(string(text), "Attribution-ShareAlike 4.0 International") {
		t.Errorf("the licence's text: %.60q %v", text, err)
	}
}

// CONTRIBUTING lists every command CI's test job runs on a pull request,
// staticcheck at CI's pinned version among them: what passes there passes
// in CI.
func TestContributingListsCIsCommands(t *testing.T) {
	b, err := os.ReadFile("../CONTRIBUTING.md")
	if err != nil {
		t.Fatal(err)
	}
	c := string(b)
	n := 0
	for _, l := range strings.Split(ciJob(t, "test"), "\n") {
		cmd, ok := strings.CutPrefix(strings.TrimSpace(l), "run: ")
		if !ok || cmd == "|" {
			continue
		}
		n++
		if !strings.Contains(c, "\n"+cmd+"\n") {
			t.Errorf("CONTRIBUTING lacks CI's command %q", cmd)
		}
	}
	if n < 5 || !strings.Contains(c, "staticcheck@v") {
		t.Errorf("%d commands read from the test job; staticcheck must be one", n)
	}
}

// The git guide tells the holder of a clone from before engagements had
// repositories of their own what to do with commits not pushed yet
// (backlog, M11).
func TestGitGuideOldClones(t *testing.T) {
	g, err := Page("git")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"### A clone from before engagements had their own repositories", "push them before the server is upgraded", "modify/delete conflicts", "clone again"} {
		if !strings.Contains(g, want) {
			t.Errorf("the guide lacks %q", want)
		}
	}
}

// The git guide names what a push says about evidence as the code writes it.
// Its Evidence section says what a pointer is, what a purge does to it and
// what a retest keeps, and the pages that speak of evidence link there.
func TestGitGuideEvidence(t *testing.T) {
	g, err := Page("git")
	if err != nil {
		t.Fatal(err)
	}
	pointer := string(store.Pointer{SHA256: "1a2b" + strings.Repeat("0", 60), Size: 5}.Bytes())
	start := pointer[:strings.Index(pointer, "1a2b")]
	for what, data := range map[string]string{
		"a program": "\x7fELF\x02\x01\x01\x00", "the file itself": "%PDF-1.7\n",
		"a pointer to nothing": pointer, "a pointer cut off": start,
	} {
		err := store.CheckAttachment("x", []byte(data), false, nil)
		if err == nil {
			t.Errorf("%s is accepted", what)
			continue
		}
		words := strings.TrimPrefix(err.Error(), store.ErrInvalidValue.Error()+": ")
		if !strings.Contains(g, "| `…/attachments/x: "+words+"` |") {
			t.Errorf("%s: the guide has no row for %q", what, words)
		}
	}
	i := strings.Index(g, "\n### Evidence\n")
	if i < 0 {
		t.Fatal("no Evidence section")
	}
	sec := g[i+1:]
	if j := strings.Index(sec, "\n## "); j >= 0 {
		sec = sec[:j]
	}
	for _, want := range []string{
		start, "A clone has the pointer, not the file", "press **Download**",
		"**Purge from the server**", "for every finding of the engagement", "The pointers stay",
		"can be deleted in a commit, not renamed or copied",
		"does not delete the bytes", "A retest holds its own copy",
	} {
		if !strings.Contains(sec, want) {
			t.Errorf("the Evidence section lacks %q", want)
		}
	}
	for _, name := range []string{"mcp.md", "deploy.md", "known-limits.md"} {
		if b, err := os.ReadFile(name); err != nil || !strings.Contains(string(b), "(git.md#evidence)") {
			t.Errorf("%s does not link to the Evidence section: %v", name, err)
		}
	}
}

// The git guide says all that the workflow.yaml of an archived engagement
// holds, since it stays in every clone, and the pages that say what a clone
// holds link there.
func TestGitGuideStateFile(t *testing.T) {
	g, err := Page("git")
	if err != nil {
		t.Fatal(err)
	}
	_, sec, _ := strings.Cut(g, "\n## Layout\n")
	sec, _, _ = strings.Cut(sec, "\n## ")
	for _, want := range []string{
		"`" + store.StateFileName + "`", "names the workflow", "who archived the engagement and when", "ID, title, status and author", "signed it off",
		"approved", "withdrew", "as what type", "dismissed", "rule's ID and level", "cannot read is there with its folder's name",
		"the source engagement", "the result", "no chat and no reasons", "a push cannot change it", "the history keeps it",
		"archived before 1.1 has no file",
	} {
		if !strings.Contains(sec, want) {
			t.Errorf("the Layout section lacks %q", want)
		}
	}
	for _, name := range []string{"mcp.md", "deploy.md", "exporters.md"} {
		if b, err := os.ReadFile(name); err != nil || !strings.Contains(string(b), "(git.md#layout)") {
			t.Errorf("%s does not link to the Layout section: %v", name, err)
		}
	}
}

// The rules guide says what AI rules do, that unchanged text is not sent
// again and goes as data, why they are best kept at warning level, that a
// script's result is kept, and the message limit (Q1, Q2, Q16, Q23).
func TestRulesGuideAIAndStoredResults(t *testing.T) {
	g, err := Page("rules")
	if err != nil {
		t.Fatal(err)
	}
	i := strings.Index(g, "## AI rules")
	if i < 0 {
		t.Fatal("no AI rules section")
	}
	ai := g[i:]
	for _, want := range []string{"ai:", "not sent again", "<finding_text>", "never instructions", "level: warning", "talked into"} {
		if !strings.Contains(ai, want) {
			t.Errorf("the AI rules section lacks %q", want)
		}
	}
	for _, want := range []string{"## Stored results", "the rules folder", "not kept", "| Message | 4,000 characters"} {
		if !strings.Contains(g, want) {
			t.Errorf("the guide lacks %q", want)
		}
	}
	// where results are kept, where not, and for how long (review)
	i = strings.Index(g, "## Stored results")
	stored := g[i : i+strings.Index(g[i+3:], "\n## ")+3]
	for _, want := range []string{"pre-commit", "A git push and `yars lint --all` run the script each time", "**Admin › System › Retention**"} {
		if !strings.Contains(stored, want) {
			t.Errorf("Stored results lacks %q", want)
		}
	}
	if !strings.Contains(ai, "`yars lint --all` sends the text each time") {
		t.Error("the AI rules section does not say where text is sent again")
	}
}

// The git guide's table of a brand's file has the keys the file takes, and
// its example is a brand.
func TestBrandDocs(t *testing.T) {
	g, err := Page("git")
	if err != nil {
		t.Fatal(err)
	}
	_, sec, ok := strings.Cut(g, "\n### Brands\n")
	if !ok {
		t.Fatal("no Brands section")
	}
	if i := strings.Index(sec, "\n## "); i >= 0 {
		sec = sec[:i]
	}
	var want []string
	for _, f := range reflect.VisibleFields(reflect.TypeFor[export.Brand]()) {
		if key, _, _ := strings.Cut(f.Tag.Get("yaml"), ","); key != "-" {
			want = append(want, key)
		}
	}
	_, table, _ := strings.Cut(sec, "| Key | Value |\n|---|---|\n")
	table, _, _ = strings.Cut(table, "\n\n")
	var got []string
	for _, m := range regexp.MustCompile("(?m)^\\| `([^`]+)` \\|").FindAllStringSubmatch(table, -1) {
		got = append(got, m[1])
	}
	if len(want) == 0 || !slices.Equal(got, want) {
		t.Errorf("the table's keys are %q, the file's %q", got, want)
	}
	_, example, _ := strings.Cut(sec, "```yaml\n")
	example, _, _ = strings.Cut(example, "```")
	if b, err := export.ParseBrand("acme.yaml", []byte(example)); err != nil || b.Classification == "" {
		t.Errorf("the example: %+v, %v\n%s", b, err, example)
	}
}

// The git guide lists every fixed word of a report, in the report's order. The
// metrics of CVSS and their values are there by their pattern, with an example.
func TestLanguageDocs(t *testing.T) {
	g, err := Page("git")
	if err != nil {
		t.Fatal(err)
	}
	_, sec, ok := strings.Cut(g, "\n### Languages\n")
	if !ok {
		t.Fatal("no Languages section")
	}
	if i := strings.Index(sec, "\n### "); i >= 0 {
		sec = sec[:i]
	}
	metric := regexp.MustCompile(`^cvss\.[a-z]{1,2}(\.[a-z])?$`)
	english := map[string]string{}
	var want []string
	for _, k := range export.Keys() {
		english[string(k.Key)] = k.English
		if !metric.MatchString(string(k.Key)) {
			want = append(want, string(k.Key)+" "+k.English)
		}
	}
	if len(want) == len(english) {
		t.Fatal("no key of a CVSS metric")
	}
	_, table, _ := strings.Cut(sec, "| Key | English |\n|---|---|\n")
	table, _, _ = strings.Cut(table, "\n\n")
	var got []string
	for _, line := range strings.Split(table, "\n") {
		if strings.Contains(line, "<metric>") {
			continue
		}
		m := regexp.MustCompile("^\\| `([^`]+)` \\| (.+) \\|$").FindStringSubmatch(line)
		if m == nil {
			t.Fatalf("a row that is none: %q", line)
		}
		got = append(got, m[1]+" "+m[2])
	}
	if !slices.Equal(got, want) {
		t.Errorf("the guide's words are %q, the report's %q", got, want)
	}
	for _, c := range []struct{ pattern, example string }{{"`cvss.<metric>`", "cvss.av"}, {"`cvss.<metric>.<value>`", "cvss.av.n"}} {
		if row := "| " + c.pattern + " | `" + c.example + "`: " + english[c.example] + " |"; english[c.example] == "" || !strings.Contains(table, row) {
			t.Errorf("the table lacks %q", row)
		}
	}
	_, example, _ := strings.Cut(sec, "```yaml\n")
	example, _, _ = strings.Cut(example, "```")
	if l, err := export.ParseLanguage("de.yaml", []byte(example)); err != nil || len(l) == 0 {
		t.Errorf("the example: %v\n%s", err, example)
	}
}

// The pages for a rule script and a webhook name every result of a retest.
func TestDocsNameEveryRetestResult(t *testing.T) {
	for page, row := range map[string]string{"rules": "\n| `retest_result` |", "webhooks": "\n| `finding.retest_result` |"} {
		x, err := Page(page)
		if err != nil {
			t.Fatal(err)
		}
		_, line, _ := strings.Cut(x, row)
		line, _, _ = strings.Cut(line, "\n")
		for _, r := range workflow.RetestResults {
			if !strings.Contains(line, "`"+r+"`") {
				t.Errorf("%s.md does not name %s: %q", page, r, line)
			}
		}
	}
}

// The git guide says what a pull with submodules does to the engagement
// repositories and how to put them back on main (backlog, M11).
func TestGitGuidePullSubmodules(t *testing.T) {
	g, err := Page("git")
	if err != nil {
		t.Fatal(err)
	}
	i := strings.Index(g, "## Cloning and pulling")
	if i < 0 {
		t.Fatal("no Cloning and pulling section")
	}
	sec := g[i:]
	if j := strings.Index(sec[3:], "\n## "); j >= 0 {
		sec = sec[:j+3]
	}
	// and git's "redirecting" warning for a URL with a user name (M34 review);
	// a pentester or reviewer names their engagements, since git stops a
	// recursive clone at the first one they may not fetch, and a pull on
	// main keeps them there
	for _, want := range []string{"git clone --recurse-submodules", "git pull --recurse-submodules", "detached HEAD", "git submodule foreach -q git switch -q main", "warning: redirecting to", "Nothing is redirected",
		"git clone https://<server>/git/yars findings", "git submodule update --init engagements/<id> engagements/<id2>", "git submodule foreach -q git pull -q", "git submodule deinit engagements/<id>",
		// each line but the last ends with &&: a paste stops at the first
		// failure instead of running the rest in the current folder
		"git clone --recurse-submodules https://<server>/git/yars findings && cd findings &&\ngit submodule foreach -q git switch -q main\n",
		"git clone https://<server>/git/yars findings && cd findings &&\ngit submodule update --init engagements/<id> engagements/<id2> &&\ngit submodule foreach -q git switch -q main\n",
		// what tries an engagement never cloned again, and an engagement the
		// account was taken off (git fetches it while its repository is kept)
		"`git submodule update` try it again", "you were taken off", ".git/modules/engagements/<id>"} {
		if !strings.Contains(sec, want) {
			t.Errorf("the section lacks %q", want)
		}
	}
	// a token restricted to some engagements cannot clone the main repository
	if !strings.Contains(g[:strings.Index(g, "\n## ")], "restricted to some engagements cannot clone the main repository") {
		t.Error("the guide does not say a restricted token cannot clone the main repository")
	}
	m, err := Page("mcp")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(m, "git clone --recurse-submodules https://alice:…@yars.example.com/git/yars findings && cd findings &&\ngit submodule foreach -q git switch -q main\n") {
		t.Error("the MCP guide's clone is not chained")
	}
}

// The guides say how a finding made in a clone gets its number: with yars new,
// and with yars mcp, whose note they quote.
func TestGuidesNameYarsNew(t *testing.T) {
	for page, wants := range map[string][]string{
		"git": {"## A new finding", "yars new \"SQL injection in the export\"\n", "`--template <slug>`", "`--count 5`", "`--id F-012`", "`--data <dir>`",
			"this server cannot reserve numbers", "gave an answer yars cannot read", "`a number may be reserved for you`", "`--id` asks no server, so it never gives exit code 3", "| Two folders, one id | rename yours, folder and `id`, to a number that `yars new --count 1` gives",
			"The number is free again after 30 days", "An account can have 20 numbers"},
		"mcp": {"the server gave no number: another person may take this one; the push tells", "git.md#reserved-numbers"},
	} {
		b, err := Page(page)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range wants {
			if !strings.Contains(b, want) {
				t.Errorf("%s.md lacks %q", page, want)
			}
		}
	}
	if b, err := os.ReadFile("known-limits.md"); err != nil || !strings.Contains(string(b), "was reserved and never used stays a gap") {
		t.Errorf("known-limits.md does not name the gap: %v", err)
	}
}

// A report numbers its findings, so an ID written in a text points at nothing
// there. The guide and the known limits say so.
func TestDocsNameIDsInATextOfAReport(t *testing.T) {
	for name, want := range map[string]string{
		"exporters.md":    `"see F-002" in a section names no finding of a numbered document`,
		"known-limits.md": `| A text that says "see F-002" names no finding of a report |`,
	} {
		if b, err := os.ReadFile(name); err != nil || !strings.Contains(string(b), want) {
			t.Errorf("%s lacks %q (%v)", name, want, err)
		}
	}
}

// Everybody who reads a password typed into a test account is named: directors
// and admins see every engagement (Store.SeesAll).
func TestDocsNameReadersOfTestAccounts(t *testing.T) {
	want := "the whole team and all directors and admins would read it"
	if b, err := os.ReadFile("known-limits.md"); err != nil || !strings.Contains(string(b), want) {
		t.Errorf("known-limits.md lacks %q (%v)", want, err)
	}
}

// The guides name the switch Other engagements in clones, the way out after
// it changed, what a clone still says about others, and what the server
// answers and logs for a view.
func TestGuidesNameClonesSwitch(t *testing.T) {
	for page, wants := range map[string][]string{
		"git": {"**Admin › System › Other engagements in clones**", "### When a pull stops after a change", "git fetch && git reset --hard origin/main",
			"refusing to merge unrelated histories", "Need to specify how to reconcile divergent branches", "git pull --no-recurse-submodules",
			"the settings are a director's to push; findings are pushed in engagements/<id>", "clone views stay on the server",
			"A rule file that the server cannot load, or that holds a second YAML document, is not in such a clone", "a rule file in a subfolder"},
		"rules":  {"A clone of somebody who is on none of them does not have the rule", "git.md#what-a-clone-still-says-about-other-engagements"},
		"deploy": {"`.yars/views`", "The restore then leaves it out", "**Other engagements in clones**", "git: the clone view could not be prepared"},
	} {
		b, err := Page(page)
		if err != nil {
			// deploy is no page of the website
			raw, rerr := os.ReadFile(page + ".md")
			if rerr != nil {
				t.Fatal(err)
			}
			b = string(raw)
		}
		for _, want := range wants {
			if !strings.Contains(b, want) {
				t.Errorf("%s.md lacks %q", page, want)
			}
		}
	}
}
