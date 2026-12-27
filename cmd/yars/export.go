package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/export"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/outbound"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/webhook"
	"github.com/abno525/yars/internal/workflow"
)

// exportRunner runs the destinations of a data folder. Its HTTP client
// sends a destination's key and the findings to the configured address
// only: a redirect to another host is refused (outbound.Client).
func exportRunner(dataDir string) *export.Runner {
	pandoc, _ := exec.LookPath("pandoc")
	return &export.Runner{Dir: filepath.Join(dataDir, ".yars", "exporters"), PandocPath: pandoc,
		HTTP: outbound.Client(60 * time.Second), Getenv: os.Getenv}
}

// cmdExport runs an exporter from the command line:
//
//	yars export --data <dir> --exporter <id> [--out file] [--force] [--mark --as <user>] <eng> [<finding-dir>…]
//
// The file is written for the user alone (0600) and replaces none without
// --force. A device or a pipe named by --out is written into.
func cmdExport(args []string, out io.Writer) (int, error) {
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	data := dataFlag(fs)
	exID := fs.String("exporter", "", "exporter id (file name in .yars/exporters without .yaml)")
	outPath := fs.String("out", "", "output file (default: <engagement>.<ext> in the current directory)")
	force := fs.Bool("force", false, "replace the output file when it exists")
	mark := fs.Bool("mark", false, "mark exported complete findings reported")
	as := fs.String("as", "", "account used with --mark: a director or a lead of the engagement")
	fs.SetOutput(out)
	if err := fs.Parse(args); err != nil {
		return 2, err
	}
	if fs.NArg() < 1 {
		return 2, fmt.Errorf("usage: yars export --exporter <id> <engagement> [<finding-dir>…]")
	}
	for _, a := range fs.Args()[1:] { // the flag package stops at the engagement
		if strings.HasPrefix(a, "-") {
			return 2, fmt.Errorf("usage: yars export [flags] <engagement> [<finding>…]: flags go before the engagement; %q is after it", a)
		}
	}
	r, err := openData(fs, *data)
	if err != nil {
		return 2, err
	}
	cfg, err := config.Load(r.Dir)
	if err != nil {
		return 2, err
	}
	run := exportRunner(r.Dir)
	exs, loadErrs := export.Load(run.Dir)
	var ex *export.Exporter
	for i := range exs {
		if exs[i].ID == *exID {
			ex = &exs[i]
		}
	}
	if ex == nil {
		for _, err := range loadErrs { // its file is there but does not load: say why
			if strings.HasPrefix(err.Error(), *exID+".yaml: ") {
				return 2, err
			}
		}
		return 2, fmt.Errorf("unknown exporter %q", *exID)
	}
	// a file that is there is not replaced: said before anything runs (a
	// destination that publishes writes no file)
	if *outPath != "" && !*force && !ex.Service() {
		if _, err := os.Lstat(*outPath); err == nil && !writesThrough(*outPath) {
			return 2, existsErr(*outPath)
		}
	}
	d, err := existingDB(r.Dir)
	if err != nil {
		return 2, err
	}
	if d != nil {
		defer d.Close()
	}
	marks := *mark && ex.Marks()
	if marks && d == nil {
		return 2, fmt.Errorf("--mark needs the server's data directory (workflow state is in its database)")
	}
	st := store.New(r, cfg, d)
	st.Logger = termLogger()
	if d != nil {
		// queues what the webhooks take; the server sends it
		st.OnEvent((&webhook.Service{DB: d, BaseURL: func() string { return cfg.BaseURL }, Logger: st.Logger}).Handle)
	}
	e, err := st.Engagement(fs.Arg(0))
	if err != nil {
		return 2, err
	}
	// --mark's account is checked before anything is exported, with its role
	// on the engagement
	var marker config.User
	if marks {
		u, ok, err := d.User(*as)
		if err != nil {
			return 2, err
		}
		if !ok {
			if cfg.Simple() { // every account is a director: no role to name
				return 2, fmt.Errorf("--mark needs --as <account>")
			}
			return 2, fmt.Errorf("--mark needs --as <a director or a lead of %s>", e.ID)
		}
		if u.Disabled {
			return 2, store.ErrAccount
		}
		if marker = st.In(u, e.ID); !workflow.AtLeast(marker, "director") {
			return 2, fmt.Errorf("--mark needs --as <a director or a lead of %s>: %s is a %s", e.ID, u.Username, workflow.Role(marker))
		}
	}
	// an archived engagement is read only: a file can be made of it, but
	// nothing is sent or marked
	if (marks || ex.Service()) && st.Archived(e.ID) {
		return 2, store.ErrArchived
	}
	refs, err := st.ListFindings(e.ID)
	if err != nil {
		return 2, err
	}
	// named findings, as the website names them: folder, ID or number
	named := map[string]bool{}
	var missing []string
	for _, name := range fs.Args()[1:] {
		ref, err := st.Finding(e.ID, name)
		if errors.Is(err, store.ErrNotFound) {
			missing = append(missing, name)
			continue
		} else if err != nil {
			return 2, err
		}
		// only finished findings leave YARS, as on the website
		if s := ref.F.Meta.Status; s != "complete" && s != "reported" {
			return 2, fmt.Errorf("%s is %s: only complete and reported findings are exported", ref.F.Meta.ID, s)
		} else if !slices.Contains(ex.Statuses, s) { // and only those the exporter takes
			return 2, fmt.Errorf("%s is %s: %s exports %s findings only", ref.F.Meta.ID, s, ex.ID, strings.Join(ex.Statuses, " and "))
		}
		named[ref.Dir] = true
	}
	if len(missing) > 0 {
		return 2, fmt.Errorf("no finding matches %s", strings.Join(missing, ", "))
	}
	if fs.NArg() == 1 {
		// all of them: one that cannot be read may be a finished one, and nothing
		// would say that it is missing. Who names the findings has chosen.
		dirs, err := st.FindingDirs(e.ID)
		if err != nil {
			return 1, err
		}
		for _, dir := range dirs {
			if slices.ContainsFunc(refs, func(r store.FindingRef) bool { return r.Dir == dir }) {
				continue
			}
			if _, err := st.Finding(e.ID, dir); err != nil && !errors.Is(err, store.ErrNotFound) {
				return 1, err
			}
		}
	}
	var picked []store.FindingRef
	for _, ref := range refs {
		if !workflow.Active(ref.F.Meta.Status) {
			continue // withdrawn findings are never exported
		}
		if (fs.NArg() > 1 && named[ref.Dir]) || (fs.NArg() == 1 && slices.Contains(ex.Statuses, ref.F.Meta.Status)) {
			picked = append(picked, ref)
		}
	}
	if len(picked) == 0 {
		return 2, fmt.Errorf("no findings selected")
	}
	dirOf := map[*finding.Finding]string{}
	for _, p := range picked {
		dirOf[p.F] = p.Dir
	}
	// a brand that is not read refuses every report, but no script and no Jira
	// issue; any other part stops the command
	in := export.ReadInput(st, cfg, e, picked)
	switch {
	case len(in.ReportErrs) > 0:
		return 1, in.ReportErrs[0].Err
	case in.OrderErr != nil:
		return 1, fmt.Errorf("engagement %s: report/order.yaml: %w", e.ID, in.OrderErr)
	case in.ScopeErr != nil:
		return 1, fmt.Errorf("engagement %s: %w", e.ID, in.ScopeErr)
	case in.CoverageErr != nil:
		return 1, fmt.Errorf("engagement %s: %w", e.ID, in.CoverageErr)
	}
	var authors, finders, coAuthors []string // of every finding, not only of those exported
	for _, ref := range refs {
		if m := ref.F.Meta; workflow.Active(m.Status) {
			authors, coAuthors = append(authors, m.Author), append(coAuthors, m.CoAuthorNames()...)
			if m.Retest == nil { // who found a copied one tested its source
				finders = append(finders, m.FinderNames()...)
			}
		}
	}
	if in.Testers, err = st.Testers(e, authors, finders, coAuthors...); err != nil {
		return 1, err
	}
	// a service destination updates the page or issue it made before, as the
	// website does and from the same rows: a finding's own, or, for the one
	// Confluence page of several findings, the row without a finding
	remoteKey := func(id string) string {
		if ex.Type == "confluence" && len(picked) > 1 {
			return export.PageKey
		}
		return id
	}
	if ex.Service() && d != nil {
		in.Known = map[string]export.Remote{}
		for _, p := range picked {
			k := remoteKey(p.F.Meta.ID)
			if _, seen := in.Known[k]; seen {
				continue
			}
			rm, ok, err := ex.Remembered(d, e.ID, k)
			if err != nil {
				return 1, err
			}
			if ok {
				in.Known[k] = rm
			}
		}
	}
	if ex.Type == "jira" && d != nil {
		in.Files = d.ExportFiles(ex.ID, ex.Target(), e.ID)
	}
	if ex.Type == "jira" && d != nil {
		// stored again by remember, which says why it is not
		in.Sent = func(it export.Item) { _ = d.SetExportRemote(ex.RemoteRow(e.ID, remoteKey(it.ID), it)) }
	}
	// with an error too: the page a failed push made, which the next run fills
	remember := func(res export.Result) {
		if d == nil {
			return
		}
		stored := map[string]bool{}
		for _, it := range res.Items {
			k := remoteKey(it.ID)
			if it.Remote.ID == "" || stored[k] {
				continue
			}
			stored[k] = true
			err, statusErr := ex.Remember(d, e.ID, k, it)
			if err != nil { // the push stands
				fmt.Fprintln(out, "not remembered:", err)
			}
			if statusErr != nil {
				fmt.Fprintln(out, "status not remembered:", statusErr)
			}
		}
	}
	// what arrived, each finding as it was read for it and its attachments then
	// (store.AttachmentsHash): --mark marks none that changed since
	var arrived []store.FindingRef
	files := map[string]string{} // by folder
	readFiles := func(dir string) error {
		if !marks {
			return nil
		}
		h, err := st.AttachmentsHash(e.ID, dir)
		files[dir] = h
		return err
	}
	// what became of each finding, for the history and the webhooks
	items := make([]store.SentItem, len(picked))
	at := map[string]*store.SentItem{} // by folder
	for i, p := range picked {
		items[i] = store.SentItem{ID: p.F.Meta.ID, Dir: p.Dir, Author: p.F.Meta.Author}
		at[p.Dir] = &items[i]
	}
	record := func() {
		st.RecordExport(store.Exported{By: config.User{Username: "cli"}, Eng: e.ID, Dest: ex.ID, Items: items})
	}
	ctx, done := untilStopped()
	defer done()
	var failed []error // findings that did not arrive while others may have
	if ex.Type == "jira" {
		// an issue each, as the website sends them, with the exporter's time for
		// each. One that fails does not stop the others, and as this can take
		// long each is read again when its turn comes.
		pause := false
		for _, f := range in.Ordered() {
			id, dir := f.Meta.ID, dirOf[f]
			it := at[dir]
			// why is what the history says of err
			notSent := func(err error, why string) {
				failed = append(failed, fmt.Errorf("%s is not sent: %w", id, err))
				it.Error = "not sent: " + why
			}
			if pause {
				err := errors.New("the service asked for a pause")
				notSent(err, err.Error())
				continue
			}
			if ctx.Err() != nil {
				notSent(errStopped, "the command was stopped")
				continue
			}
			if st.Archived(e.ID) {
				notSent(store.ErrArchived, store.ErrArchived.Error())
				continue
			}
			ref, err := st.Finding(e.ID, dir)
			if err == nil && !slices.Contains(ex.Statuses, ref.F.Meta.Status) {
				notSent(fmt.Errorf("it is %s", ref.F.Meta.Status), id+" is "+ref.F.Meta.Status)
				continue
			}
			if err == nil {
				err = readFiles(dir)
			}
			if err != nil { // it can name a path of the server
				notSent(err, "the finding could not be read")
				continue
			}
			it.SentAs = "server"
			in.Findings = []*finding.Finding{ref.F}
			in.Attachment = export.Attachments(st, e.ID, []store.FindingRef{ref}, nil)
			one, err := run.Run(ctx, *ex, in)
			in.SkipStatus = in.SkipStatus || one.StatusFailed // another read could take as long
			remember(one)
			if len(one.Items) == 1 {
				it.Note = one.Items[0].Note()
			}
			if err != nil {
				failed, pause = append(failed, err), export.TooMany(err)
				it.Error = err.Error()
			} else {
				it.OK, it.URL = true, one.URL
				if len(one.Items) == 1 {
					it.Action = one.Items[0].Action
				}
				arrived = append(arrived, ref)
				fmt.Fprintln(out, "published:", one.URL)
			}
			if it.Note != "" {
				fmt.Fprintln(out, id+":", it.Note)
			}
		}
	} else {
		for _, p := range picked {
			if err := readFiles(p.Dir); err != nil {
				return 1, err
			}
		}
		// one page or one file: every finding shares what became of it
		all := func(set func(it *store.SentItem)) {
			for i := range items {
				set(&items[i])
			}
		}
		if ex.Service() {
			all(func(it *store.SentItem) { it.SentAs = "server" })
		}
		res, err := run.Run(ctx, *ex, in)
		remember(res)
		if err != nil {
			if ex.Service() || ctx.Err() == nil { // a file that was cut off is no failed export
				all(func(it *store.SentItem) { it.Error = err.Error() })
				record()
			}
			return 1, err
		}
		if res.Pushed {
			fmt.Fprintln(out, "published:", res.URL)
		} else {
			dst := *outPath
			if dst == "" {
				dst = res.Filename
			}
			if err := writeExport(dst, res.Data, *force); err != nil {
				all(func(it *store.SentItem) { it.Error = "the file is not written" }) // err names a path of the server
				record()
				return 1, err
			}
			fmt.Fprintln(out, "wrote", dst)
		}
		all(func(it *store.SentItem) { it.OK, it.URL = true, res.URL })
		for _, r := range res.Items {
			all(func(it *store.SentItem) {
				if it.ID == r.ID {
					it.Action = r.Action
				}
			})
		}
		arrived = picked
	}
	code := 0
	if len(failed) > 0 {
		code = 1
	}
	if *mark && !ex.Marks() {
		// said, so the command does not look as if it marked
		fmt.Fprintln(out, "not marked:", ex.ID, "has mark_reported off")
	}
	if marks {
		for _, p := range arrived {
			if p.F.Meta.Status == "complete" {
				if err := st.MarkExported(e.ID, p.Dir, ex.Name, p.Full, files[p.Dir], marker); err != nil {
					fmt.Fprintln(out, "not marked", p.F.Meta.ID+":", err)
					code = 1 // the export stands; the others are still marked
					at[p.Dir].Error = store.NotMarked(err)
				} else {
					fmt.Fprintln(out, "marked reported", p.F.Meta.ID)
					at[p.Dir].Marked = true
				}
			}
		}
	}
	record()
	return code, errors.Join(failed...)
}

func existsErr(file string) error {
	return fmt.Errorf("%s exists already (use --force to replace it)", file)
}

// writesThrough says dst names something that is there and is no file to
// protect or replace: a device, a pipe or a socket (/dev/null, a FIFO,
// /dev/stdout into a pipe or a terminal). A link is followed here, so a
// link to a file or a folder is not one of them.
func writesThrough(dst string) bool {
	info, err := os.Stat(dst)
	return err == nil && !info.Mode().IsRegular() && !info.IsDir()
}

// writeExport writes an export file for the user alone (0600). It replaces
// no file; with force it does, through a new file renamed into place, so
// the old file's mode is not kept and a link is replaced, not followed.
// A device or a pipe is written into, with or without force, and stays
// what it is.
func writeExport(dst string, data []byte, force bool) error {
	var f *os.File
	var err error
	if writesThrough(dst) {
		if f, err = os.OpenFile(dst, os.O_WRONLY, 0); err != nil {
			return err
		}
		// a file put there since the look is not written into
		if info, serr := f.Stat(); serr != nil || info.Mode().IsRegular() || info.IsDir() {
			f.Close()
			return existsErr(dst)
		}
		_, err = f.Write(data)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		return err
	}
	if force {
		f, err = os.CreateTemp(filepath.Dir(dst), "."+filepath.Base(dst)+".*") // 0600
	} else if f, err = os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600); os.IsExist(err) {
		return existsErr(dst)
	}
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && force {
		err = os.Rename(f.Name(), dst)
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}
