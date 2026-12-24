package store

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/rules"
	"github.com/abno525/yars/internal/workflow"
)

// viewsDir holds a repository for each account that does not see every
// engagement: the main repository as that account may see it. A view has a
// .git folder and an empty work tree. It has objects of its own and shares
// none with the main repository, so what it does not hold cannot be fetched
// from it by any protocol.
const viewsDir = ".yars/views"

// viewSubject is the subject of every commit of a view.
const viewSubject = "update"

// viewFolders are the folders under .yars that a view has, every file of
// them. The rule files among them go through rules.Without. A folder that a
// clone needs must be named here.
var viewFolders = []string{"rules", "exporters", "templates", "brands", "languages"}

// viewTop are the files outside .yars that a view has as they are.
var viewTop = []string{"README.md", ".gitignore", ".gitattributes", "engagements/.gitkeep"}

// mainViews is what is remembered of the accounts' views of the main repo, by
// folder.
type mainViews struct {
	// made is what each view was made from: with the same again there is
	// nothing to do. Read and written under locks.main only.
	made map[string]string
	// setUp are the folders this process has set up (setUpView). Read without
	// the main lock too: the later requests of a fetch do not wait for it.
	setUp sync.Map
}

func (v *mainViews) isSetUp(dir string) bool {
	_, ok := v.setUp.Load(dir)
	return ok
}

func (v *mainViews) markSetUp(dir string) { v.setUp.Store(dir, true) }

func (v *mainViews) dropSetUp(dir string) { v.setUp.Delete(dir) }

// HidesEngagements reports whether accounts clone their own engagements only.
func (s *Store) HidesEngagements() (bool, error) {
	if s.db == nil {
		return false, nil
	}
	v, err := s.db.Setting(db.HideEngagementsKey)
	return err == nil && v == "on", err
}

// SetHidesEngagements switches it as actor (admins only), audited when it
// changes.
func (s *Store) SetHidesEngagements(on bool, actor config.User) error {
	if s.db == nil {
		return ErrNoDB
	}
	if !actor.IsAdmin {
		return &workflow.Denied{Reason: "only an admin can change what clones show"}
	}
	was, err := s.HidesEngagements()
	if err != nil || was == on {
		return err
	}
	v, word := "", "shown"
	if on {
		v, word = "on", "hidden"
	}
	if err := s.db.SetSetting(db.HideEngagementsKey, v); err != nil {
		return err
	}
	return s.db.Audit(actor.Username, "setting.clones", "", word)
}

// viewName is the folder of username's view. Not the name itself: two old
// accounts can differ in the case of letters only (UsernameClashes), and
// some file systems would give them one folder.
func viewName(username string) string {
	h := sha256.Sum256([]byte(username))
	return hex.EncodeToString(h[:16])
}

// isViewName reports whether name has the form viewName gives.
func isViewName(name string) bool {
	return len(name) == 32 && strings.Trim(name, "0123456789abcdef") == ""
}

// MainView is the repository u gets for the main one: nil for the main one
// itself (who sees every engagement, and everyone while the setting is off).
// refresh brings it up to date first; a view that does not exist yet is
// always made. An error never means the main one.
func (s *Store) MainView(u config.User, refresh bool) (*gitrepo.Repo, error) {
	if s.db == nil || s.SeesAll(u) {
		return nil, nil
	}
	if on, err := s.HidesEngagements(); err != nil || !on {
		return nil, err
	}
	dir := filepath.Join(s.repo.Dir, filepath.FromSlash(viewsDir), viewName(u.Username))
	r, err := s.mainView(u, dir, refresh)
	if err != nil {
		// the folder's name says nothing: an admin must know which one it is
		return nil, fmt.Errorf("clone view %s: %w", dir, err)
	}
	return r, nil
}

func (s *Store) mainView(u config.User, dir string, refresh bool) (*gitrepo.Repo, error) {
	if !refresh && s.viewIsSetUp(dir) {
		// the later requests of a fetch do not wait for a push to the main
		// repository
		if tip, err := gitrepo.ReadHead(dir); err == nil && tip != "" {
			return gitrepo.Open(dir)
		}
	}
	s.locks.main.Lock()
	defer s.locks.main.Unlock()
	tip, err := gitrepo.ReadHead(dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err // its history is in somebody's clone: not thrown away
	}
	var view *gitrepo.Repo
	if tip != "" {
		// git started in a broken view would climb up to the main repository.
		// Open refuses a folder that is no repository's root, so a view is
		// opened each time and never kept.
		if view, err = gitrepo.Open(dir); err != nil {
			return nil, err
		}
		if err := s.setUpView(view); err != nil {
			return nil, err
		}
		if !refresh {
			return view, nil
		}
	}
	// the team is read under the lock: a view is never older than a change
	// of the team that a later one shows
	mine, err := s.db.MemberOf(u.Username)
	if err != nil {
		return nil, err
	}
	head, err := s.freshHead("")
	if err != nil {
		return nil, err
	}
	keyOf := func(tip string) string {
		var ids []string
		for id := range mine {
			ids = append(ids, id)
		}
		slices.Sort(ids)
		return tip + " " + head + " " + strings.Join(ids, " ")
	}
	if tip != "" && s.views.made[dir] == keyOf(tip) {
		return view, nil
	}
	want, err := s.viewFiles(head, mine)
	if err != nil {
		return nil, err
	}
	var have []gitrepo.TreeEntry
	if tip == "" {
		// none yet, or what a stop left of the first one
		if err := os.RemoveAll(dir); err != nil {
			return nil, err
		}
		if view, err = gitrepo.InitAs(dir, objectFormat(head)); err != nil {
			return nil, err
		}
		s.forgetView(dir)
		if err := s.setUpView(view); err != nil {
			return nil, err
		}
	} else if have, err = view.Tree(tip); err != nil {
		return nil, err
	}
	if tip == "" || !sameTree(have, want) {
		if err := s.fillView(have, want); err != nil {
			return nil, err
		}
		if err := view.CommitTree(tip, want, viewSubject, System, time.Now()); err != nil {
			return nil, err
		}
		if tip, err = gitrepo.ReadHead(dir); err != nil {
			return nil, err
		}
		// without it the loose objects grow for ever, in every backup too
		if err := view.AutoGC(); err != nil {
			s.Log().Warn("a clone view is not cleaned up", "view", dir, "err", err)
		}
	}
	if s.views.made == nil {
		s.views.made = map[string]string{}
	}
	s.views.made[dir] = keyOf(tip)
	return view, nil
}

// setUpView makes git refuse a push to view, once in this process: a restore
// takes the setting out of the config.
func (s *Store) setUpView(view *gitrepo.Repo) error {
	if s.viewIsSetUp(view.Dir) {
		return nil
	}
	if err := view.SetConfig("http.receivepack", "false"); err != nil {
		return err
	}
	s.views.markSetUp(view.Dir)
	return nil
}

func (s *Store) viewIsSetUp(dir string) bool { return s.views.isSetUp(dir) }

// forgetView drops what is remembered of the view at dir. The caller holds the
// main lock.
func (s *Store) forgetView(dir string) {
	s.views.dropSetUp(dir)
	delete(s.views.made, dir)
}

// objectFormat is the format of a repository whose commits have ids as long
// as head.
func objectFormat(head string) string {
	if len(head) == 64 {
		return "sha256"
	}
	return "sha1"
}

// sameTree reports whether have is what want makes.
func sameTree(have []gitrepo.TreeEntry, want []gitrepo.NewFile) bool {
	if len(have) != len(want) {
		return false
	}
	at := make(map[string]gitrepo.TreeEntry, len(have))
	for _, e := range have {
		at[e.Path] = e
	}
	for _, f := range want {
		if at[f.Path] != f.TreeEntry {
			return false
		}
	}
	return true
}

// fillView reads the content of the files of want from the main repository,
// except of those the view has already (in have).
func (s *Store) fillView(have []gitrepo.TreeEntry, want []gitrepo.NewFile) error {
	held := make(map[string]bool, len(have))
	for _, e := range have {
		held[e.ID] = true
	}
	var at []int
	var ids []string
	for i, f := range want {
		if f.Mode == gitrepo.Gitlink || f.Data != nil || held[f.ID] {
			continue
		}
		at, ids = append(at, i), append(ids, f.ID)
	}
	blobs, err := s.mainBlobs(ids)
	if err != nil {
		return err
	}
	for i, b := range blobs {
		want[at[i]].Data = b
	}
	return nil
}

// mainBlobs reads blobs of the main repository; a missing one is an error.
func (s *Store) mainBlobs(ids []string) ([][]byte, error) {
	blobs, err := s.repo.Blobs(ids)
	if err != nil {
		return nil, err
	}
	for i, b := range blobs {
		if b == nil {
			return nil, fmt.Errorf("the main repository misses the object %s", ids[i])
		}
	}
	return blobs, nil
}

// viewFiles are the files of the main repository at head for an account on
// the engagements mine, each with its id, and with its content when that is
// not the main repository's own. It takes what is named here and leaves out
// everything else: a tree can hold any file an old version or a commit by
// hand put there.
func (s *Store) viewFiles(head string, mine map[string]bool) ([]gitrepo.NewFile, error) {
	tree, err := s.repo.Tree(head)
	if err != nil {
		return nil, err
	}
	var out []gitrepo.NewFile
	var ruleFiles []gitrepo.TreeEntry
	var engs []string
	for _, e := range tree {
		if e.Mode == gitrepo.Gitlink {
			if id, ok := strings.CutPrefix(e.Path, "engagements/"); ok && ValidID(id) && mine[id] {
				out, engs = append(out, gitrepo.NewFile{TreeEntry: e}), append(engs, id)
			}
			continue
		}
		if e.Mode != "100644" && e.Mode != "100755" || gitrepo.HasControl(e.Path) {
			continue
		}
		seg := strings.Split(e.Path, "/")
		switch {
		case len(seg) == 3 && seg[0] == ".yars" && seg[1] == "rules" && isRuleFile(seg[2]):
			ruleFiles = append(ruleFiles, e)
		case e.Path == ".yars/config.yaml",
			len(seg) >= 3 && seg[0] == ".yars" && slices.Contains(viewFolders, seg[1]),
			slices.Contains(viewTop, e.Path):
			out = append(out, gitrepo.NewFile{TreeEntry: e})
		}
	}
	add := func(mode, p string, b []byte) {
		out = append(out, gitrepo.NewFile{TreeEntry: gitrepo.TreeEntry{Mode: mode, ID: gitrepo.BlobID(objectFormat(head), b), Path: p}, Data: b})
	}
	ids := make([]string, len(ruleFiles))
	for i, e := range ruleFiles {
		ids[i] = e.ID
	}
	blobs, err := s.mainBlobs(ids)
	if err != nil {
		return nil, err
	}
	for i, e := range ruleFiles {
		if b, ok := rules.Without(blobs[i], func(id string) bool { return mine[id] }); ok {
			add(e.Mode, e.Path, b)
		}
	}
	if len(engs) > 0 {
		slices.Sort(engs)
		var gm strings.Builder
		for _, id := range engs {
			gm.WriteString(SubmoduleEntry(id))
		}
		add("100644", ".gitmodules", []byte(gm.String()))
	}
	return out, nil
}

// isRuleFile reports whether a file of the rules folder is one of rules, in
// any case of letters: a clone on a file system that takes R.YAML for r.yaml
// reads both.
func isRuleFile(name string) bool {
	ext := strings.ToLower(path.Ext(name))
	return ext == ".yaml" || ext == ".yml"
}

// DropViews removes the views of accounts that are gone. It removes only
// folders with the name of a view: a director could push other files there
// before 1.1.
func (s *Store) DropViews() error {
	if s.db == nil {
		return nil
	}
	s.locks.main.Lock()
	defer s.locks.main.Unlock()
	root := filepath.Join(s.repo.Dir, filepath.FromSlash(viewsDir))
	if fi, err := os.Lstat(root); errors.Is(err, fs.ErrNotExist) || err == nil && !fi.IsDir() {
		return nil
	} else if err != nil {
		return err
	}
	users, err := s.db.Users()
	if err != nil {
		return err
	}
	kept := map[string]bool{}
	for _, u := range users {
		kept[viewName(u.Username)] = true
	}
	ents, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	var left []error
	for _, e := range ents {
		// a link is no folder here: ReadDir does not follow it
		if !e.IsDir() || !isViewName(e.Name()) || kept[e.Name()] {
			continue
		}
		dir := filepath.Join(root, e.Name())
		s.forgetView(dir)
		if err := os.RemoveAll(dir); err != nil {
			left = append(left, err)
		}
	}
	return errors.Join(left...)
}
