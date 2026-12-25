package web

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"image/color"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/logs"
	"github.com/abno525/yars/internal/notify"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/webhook"
	"github.com/abno525/yars/internal/workflow"
)

// mailerFunc is a notify.Mailer made of a function.
type mailerFunc func(to, subject, body string) error

func (f mailerFunc) Send(to, subject, body string) error { return f(to, subject, body) }

// lockedBuf is the stderr of a test's server.
type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *lockedBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *lockedBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// The service log holds IDs and usernames, never text. A server that
// logs as yars serve does (logs.New, at debug) is driven through a finding's
// life with a marker of its own in every text a person types: the title,
// each section, a details row, the CVSS reasons, an asset, the names and
// content of an attachment, of evidence and of a refused file, chat, the
// reasons of a Return and of a dismissal, an engagement's name, client,
// contacts and test accounts, a search, a token's label and value, the
// passwords, the session cookies and two headers a client sets. Requests are
// made to fail on the way (a finding folder that cannot be written, a closed
// database), since an error's text carries paths and values. No marker may be
// in the log, in either format; what a line may hold is.
func TestNoPrivateTextInLog(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root writes into a read-only folder")
	}
	for _, format := range []string{logs.Text, logs.JSON} {
		t.Run(format, func(t *testing.T) {
			var out lockedBuf
			// with the ring of Admin › System and yars status, as yars serve
			ring := logs.NewRing()
			e := newEnvLog(t, slog.New(logs.HandlerRing(&out, format, slog.LevelDebug, ring)))
			// no request is a slow one, however slow the machine: a slow
			// request is a warn line, and the ring below must hold none
			e.srv.slowAfter = time.Hour
			// every part that logs has the server's logger
			if e.srv.Store.Logger == nil || e.srv.Auth.Logger == nil || e.srv.Logger == nil || e.srv.Webhooks.Logger == nil || e.srv.Notifier.Logger == nil {
				t.Fatal("a part of the server has no logger")
			}
			var marks []string
			mark := func(what string) string {
				m := "zq" + what + "7f3kq"
				marks = append(marks, m)
				return m
			}
			hdr := map[string]string{"X-Request-ID": mark("reqid"), "Authorization": "Bearer " + mark("authz"), "Referer": "http://example.com/" + mark("referer")}

			// the background work, which writes lines of its own. A webhook
			// whose address holds a secret in its path and its query: the
			// first delivery is refused, so it is tried again
			var hookCalls atomic.Int32
			hookAnswer := mark("hookanswer")
			hooks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if hookCalls.Add(1) == 1 {
					http.Error(w, hookAnswer, http.StatusInternalServerError)
				}
			}))
			t.Cleanup(hooks.Close)
			_, hookSecret, err := e.srv.Webhooks.Create(hooks.URL+"/"+mark("hookpath")+"?key="+mark("hookquery"), webhook.Events, webhook.Scope{All: true, Full: true}, "dora")
			if err != nil {
				t.Fatal(err)
			}
			marks = append(marks, hookSecret)
			// mail to an account with an address: the first is refused in the
			// server's words, which quote the address
			addr := mark("mailaddr") + "@client.example"
			d := e.srv.Store.DB()
			if err := d.SetEmail("alice", addr); err != nil {
				t.Fatal(err)
			}
			for _, ev := range []string{notify.Returned, notify.Approved, notify.Check} {
				if err := d.SetNotify("alice", ev, "email", true); err != nil {
					t.Fatal(err)
				}
			}
			var mails atomic.Int32
			// a mail per notice, so one is refused and the next sent (a
			// joined mail's line is internal/notify's TestMailBatch)
			e.srv.Notifier.Batch = 0
			e.srv.Notifier.Mail = mailerFunc(func(to, subject, body string) error {
				if mails.Add(1) == 1 {
					return &textproto.Error{Code: 550, Msg: "5.1.1 <" + to + ">: Recipient address rejected"}
				}
				return nil
			})
			// an AI provider: its first two answers are errors that echo what
			// it was sent (a 500, which is tried again, then a 403, which is
			// the call's end), the next ones name a violation in the text's
			// words (the Impact section's: a quote that is not in the text is
			// dropped)
			var aiCalls atomic.Int32
			aiKey, aiErrBody, aiQuote, aiMessage := mark("aikey"), mark("aierrorbody"), mark("sectionimp"), mark("aimessage")
			provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch aiCalls.Add(1) {
				case 1:
					http.Error(w, "you sent "+aiErrBody, http.StatusInternalServerError)
					return
				case 2:
					http.Error(w, "you sent "+aiErrBody, http.StatusForbidden)
					return
				}
				content, _ := json.Marshal(`{"violations":[{"quote":"` + aiQuote + `","message":"` + aiMessage + `"}]}`)
				io.WriteString(w, `{"choices":[{"message":{"content":`+string(content)+`}}],"usage":{"prompt_tokens":12,"completion_tokens":3}}`)
			}))
			t.Cleanup(provider.Close)
			do := func(user, method, path string, form url.Values) *httptest.ResponseRecorder {
				t.Helper()
				rec := e.do(t, user, method, path, form, hdr)
				if rec.Code >= 400 {
					b := rec.Body.String()
					t.Fatalf("%s %s: %d %s", method, path, rec.Code, b[:min(len(b), 300)])
				}
				return rec
			}

			// passwords: a new one, a wrong one, the right one
			pw := mark("password") + "A1"
			do("alice", "POST", "/settings/password", url.Values{"current": {"pw"}, "new": {pw}, "repeat": {pw}})
			if rec := e.do(t, "", "POST", "/login", url.Values{"username": {"alice"}, "password": {mark("wrongpw")}}, hdr); rec.Code != http.StatusUnauthorized {
				t.Fatalf("wrong password: %d", rec.Code)
			}
			if res := e.loginAs(t, "alice", pw); res.StatusCode != http.StatusSeeOther {
				t.Fatalf("login %d", res.StatusCode)
			}

			// an engagement with a name and a client
			do("dora", "POST", "/engagements/new", url.Values{"id": {"mark"}, "name": {mark("engname")}, "client": {mark("client")}, "member": {"alice"}})
			do("dora", "GET", "/e/mark", nil)
			do("dora", "POST", "/e/mark/settings", url.Values{"name": {mark("engname")}, "testers": {mark("testers")}, "testers_was": {""}})
			do("dora", "GET", "/e/mark/settings", nil)

			// a finding: its title is in its folder's name
			title := mark("title")
			do("alice", "POST", "/e/acme/findings/new", url.Values{"title": {title}})
			dir := "F-002-" + title
			fp := "/e/acme/f/" + dir
			if _, err := e.srv.Store.Finding("acme", dir); err != nil {
				t.Fatalf("the finding's folder is not %s: %v", dir, err)
			}
			for _, sec := range e.srv.Cfg.Sections {
				do("alice", "POST", fp+"/s/"+url.PathEscape(sec), url.Values{"body": {"Text " + mark("section"+strings.ToLower(sec[:3])) + "."}})
			}
			do("alice", "POST", fp+"/details", url.Values{"row:Location": {mark("details")}})
			do("alice", "POST", fp+"/cvss", vecForm(map[string]string{"reason_AC": mark("cvssreasonac"), "reason_C": mark("cvssreasonc"), "reason_I": mark("cvssreasoni"),
				"severity": "low", "rating": "high", "reason_severity": mark("severityreason")}))
			if ref, _ := e.srv.Store.Finding("acme", dir); ref.F.Meta.Severity != "low" || ref.F.Meta.SeverityReason == "" {
				t.Fatalf("the severity is not set: %+v", ref.F.Meta)
			}
			do("alice", "POST", fp+"/assets", url.Values{"n": {"1"}, "host_0": {mark("assethost") + ".example"}, "url_0": {"https://" + mark("asseturl") + ".example/x"}, "port_0": {"443"}, "note_0": {mark("assetnote")}})
			if rec := e.sendFile(t, "alice", fp+"/attachments", mark("filename")+".txt", []byte(mark("filecontent"))); rec.Code != 200 {
				t.Fatalf("attachment %d %s", rec.Code, rec.Body.String())
			}
			// evidence: stored, downloaded and purged; a program is refused
			evidence := []byte(pdfHead + mark("evidencecontent"))
			marks = append(marks, fmt.Sprintf("%x", sha256.Sum256(evidence)))
			evidenceName := mark("evidencename") + ".pdf"
			if rec := e.sendFile(t, "alice", fp+"/attachments", evidenceName, evidence); rec.Code != 200 {
				t.Fatalf("evidence %d %s", rec.Code, rec.Body.String())
			}
			if rec := e.sendFile(t, "alice", fp+"/attachments", mark("programname")+".bin", []byte(elfHead+mark("programcontent"))); rec.Code != http.StatusUnsupportedMediaType {
				t.Fatalf("a program: %d %s", rec.Code, rec.Body.String())
			}
			if rec := do("alice", "GET", fp+"/attachments/"+evidenceName, nil); !bytes.Equal(rec.Body.Bytes(), evidence) {
				t.Fatalf("the download: %q", rec.Body.String())
			}
			do("dora", "POST", fp+"/attachments/"+evidenceName+"/purge", evidencePurge)
			// a picture of the report sections: stored, redacted and purged; a
			// text is refused
			const rp = "/e/acme/report/attachments"
			picName := mark("reportpic") + ".png"
			for _, c := range []struct {
				path, name string
				data       []byte
				code       int
			}{
				{rp, picName, testPNG(t, color.White), http.StatusOK},
				{rp, mark("reporttext") + ".txt", []byte(mark("reportcontent")), http.StatusUnsupportedMediaType},
				{rp + "/" + picName + "/redact", mark("reportcopy"), testPNG(t, color.Black), http.StatusOK},
				{rp + "/" + mark("reportgone") + ".png/redact", "blob", testPNG(t, color.Black), http.StatusNotFound},
			} {
				if rec := e.sendFile(t, "alice", c.path, c.name, c.data); rec.Code != c.code {
					t.Fatalf("report picture %s %s: %d %s", c.path, c.name, rec.Code, rec.Body.String())
				}
			}
			do("dora", "POST", rp+"/"+picName+"/purge", url.Values{})
			// a scanner's file, imported, refused, and an issue to a draft: in
			// an engagement of its own, so the numbers here stay
			do("dora", "POST", "/engagements/new", url.Values{"id": {"scanned"}, "name": {"Scanned"}, "member": {"alice"}})
			scanFile := nessusFile(scanItem{id: 1, sev: 3, title: mark("scantitle"), hosts: 1, extra: "<plugin_output>" + mark("scanoutput") + "</plugin_output>"})
			scanFile = bytes.ReplaceAll(scanFile, []byte("h0000.example"), []byte(mark("scanhost")+".example"))
			for _, c := range []struct {
				data []byte
				code int
			}{{scanFile, http.StatusSeeOther}, {[]byte(mark("scanbroken")), http.StatusBadRequest}, {[]byte("title," + mark("scancolumn") + "\na,b\n"), http.StatusBadRequest}} {
				if rec := e.importScan(t, "alice", "/e/scanned/scans", mark("scanfile")+".nessus", c.data); rec.Code != c.code {
					t.Fatalf("import %d %.300s", rec.Code, rec.Body.String())
				}
			}
			do("alice", "POST", "/e/scanned/scans/issues/1/template", url.Values{"template": {""}})
			do("alice", "POST", "/e/scanned/scans/pick", url.Values{"id": {"1"}, "action": {"drafts"}})
			if dirs, err := e.srv.Store.FindingDirs("scanned"); err != nil || len(dirs) != 1 {
				t.Fatalf("no draft of the issue: %v %v", dirs, err)
			}
			do("alice", "POST", "/e/scanned/scans/imports/1/remove", nil)
			// a Burp file, its issue to a lead, and a new host into each
			burp := func(path string) []byte {
				return []byte(`<issues burpVersion="1"><issue><type>7</type><name>` + mark("burptitle") + `</name><host>https://` + mark("burphost") + `.example</host><path>/` + path + `</path><severity>High</severity><issueDetail>` + mark("burpdetail") + `</issueDetail></issue></issues>`)
			}
			importOK := func(data []byte) {
				t.Helper()
				if rec := e.importScan(t, "alice", "/e/scanned/scans", mark("burpfile")+".xml", data); rec.Code != http.StatusSeeOther {
					t.Fatalf("import %d %.300s", rec.Code, rec.Body.String())
				}
			}
			issues := func() (ids []string, fresh int) {
				l, err := e.srv.Store.ScanIssues("scanned", wDora)
				if err != nil || len(l) != 2 {
					t.Fatalf("the issues: %+v %v", l, err)
				}
				return []string{fmt.Sprint(l[0].ID), fmt.Sprint(l[1].ID)}, l[0].Fresh + l[1].Fresh
			}
			importOK(burp(mark("burppath")))
			ids, _ := issues()
			do("alice", "POST", "/e/scanned/scans/pick", url.Values{"id": {ids[1]}, "action": {"lead"}})
			importOK(burp(mark("burpnew")))
			importOK(bytes.ReplaceAll(scanFile, []byte(mark("scanhost")), []byte(mark("scannew"))))
			if _, n := issues(); n != 2 {
				t.Fatalf("%d new assets, want one of each issue", n)
			}
			do("alice", "POST", "/e/scanned/scans/pick", url.Values{"id": ids, "action": {"add"}})
			if _, n := issues(); n != 0 {
				t.Fatalf("%d assets are new still", n)
			}
			do("alice", "POST", "/e/acme/report/targets/in", url.Values{"n": {"1"}, "target_0": {mark("target")}, "note_0": {mark("targetnote")}})
			do("alice", "POST", "/e/acme/coverage/INFO", url.Values{"state_WSTG-INFO-01": {"tested"}, "note_WSTG-INFO-01": {mark("coveragenote")}})
			do("alice", "POST", "/e/acme/contacts", contactsForm1(store.ContactList.Hash(nil), db.Contact{Name: mark("contactname"), Role: mark("contactrole"), Email: mark("contactmail") + "@client.example", Phone: mark("contactphone"), Hours: mark("contacthours")}))
			do("alice", "POST", "/e/acme/accounts", testAccountsForm1(store.TestAccountList.Hash(nil), db.TestAccount{Account: mark("testaccount"), Role: mark("testaccountrole"), Kept: mark("testaccountkept")}))
			// a commit that fails: git's error names its command line, and the
			// commit message holds the attachment's name
			engDir := filepath.Join(e.dir, "engagements", "acme")
			hp, err := exec.Command("git", "-C", engDir, "rev-parse", "--git-path", "hooks/pre-commit").Output()
			if err != nil {
				t.Fatal(err)
			}
			hook := strings.TrimSpace(string(hp))
			if !filepath.IsAbs(hook) {
				hook = filepath.Join(engDir, hook)
			}
			os.MkdirAll(filepath.Dir(hook), 0o755)
			if err := os.WriteFile(hook, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			refused := e.sendFile(t, "alice", fp+"/attachments", mark("failedfile")+".txt", []byte(mark("failedcontent")))
			if rec := e.sendFile(t, "alice", rp, mark("failedpic")+".png", testPNG(t, color.White)); rec.Code != http.StatusInternalServerError {
				t.Fatalf("a report picture whose commit fails: %d %s", rec.Code, rec.Body.String())
			}
			os.Remove(hook)
			if refused.Code != http.StatusInternalServerError {
				t.Fatalf("an attachment whose commit fails: %d %s", refused.Code, refused.Body.String())
			}
			do("alice", "POST", fp+"/chat", url.Values{"text": {mark("chat")}})
			// the message is edited; a second one is deleted
			cm, _ := d.Messages("acme", "F-002")
			do("alice", "POST", fp+"/chat/"+cm[len(cm)-1].ID+"/edit", url.Values{"text": {mark("chatedit")}})
			do("alice", "POST", fp+"/chat", url.Values{"text": {mark("chatgone")}})
			if cm, _ = d.Messages("acme", "F-002"); len(cm) != 2 || !strings.Contains(cm[0].Text, "chatedit") {
				t.Fatalf("the chat before the delete: %+v", cm)
			}
			do("alice", "POST", fp+"/chat/"+cm[1].ID+"/delete", url.Values{})
			do("alice", "GET", "/e/acme?q="+mark("search"), nil)
			do("alice", "GET", "/search?q="+mark("searchall"), nil)
			do("alice", "GET", fp+"?x="+mark("query"), nil)

			// a rule's error, dismissed with a reason; submit; Return with a reason
			e.rules(t, "- id: no-zq\n  target: title\n  regex_forbid: 'zqtitle'\n  message: No zq\n"+
				"- id: ai-tone\n  target: section:Impact\n  level: warning\n  ai: Never write "+mark("aiprompt")+".\n", nil)
			e.srv.wireAI()             // the engine above came after the server's start
			e.srv.runner().Backoff = 0 // the call that is tried again does not wait
			do("dora", "POST", "/admin/ai", url.Values{"provider": {"openai"}, "base_url": {provider.URL + "/" + mark("aipath")}, "model": {"m1"}, "key": {aiKey}})
			do("alice", "POST", fp+"/reviewers", url.Values{"reviewer": {"bob"}})
			if rec := e.do(t, "bob", "POST", fp+"/checks/dismiss", url.Values{"rule": {"no-zq"}, "quote": {"zqtitle"}, "reason": {mark("dismissreason")}}, hdr); rec.Code != 200 {
				t.Fatalf("dismiss %d %s", rec.Code, rec.Body.String())
			}
			do("alice", "POST", fp+"/action/submit", url.Values{})
			if ref, _ := e.srv.Store.Finding("acme", dir); ref.F.Meta.Status != "verification" {
				t.Fatalf("not submitted: %s\n%s", ref.F.Meta.Status, checksPanel(t, e.do(t, "alice", "GET", fp, nil, nil).Body.String()))
			}
			// a check whose AI call fails: the provider's first two answers
			// (Submit asks no AI rule, so the check is the first to call)
			if rec := e.do(t, "bob", "POST", fp+"/checks", url.Values{}, hdr); rec.Code != 200 {
				t.Fatalf("check %d %s", rec.Code, rec.Body.String())
			}
			e.srv.Store.WaitChecks()
			if n := aiCalls.Load(); n != 2 {
				t.Fatalf("the check whose AI call fails made %d calls", n)
			}
			// the sign-off goes through over the AI rule that could not run:
			// the "gate stayed open" line
			do("bob", "POST", fp+"/action/clear", url.Values{})
			do("bob", "POST", fp+"/action/return", url.Values{"reason": {mark("returnreason")}})
			if ref, _ := e.srv.Store.Finding("acme", dir); ref.F.Meta.Status != "draft" {
				t.Fatalf("not returned: %s", ref.F.Meta.Status)
			}

			// a request that fails: the finding's folder cannot be written
			folder := filepath.Join(e.dir, "engagements", "acme", "findings", dir)
			if err := os.Chmod(folder, 0o555); err != nil {
				t.Fatal(err)
			}
			failed := e.do(t, "alice", "POST", fp+"/s/Impact", url.Values{"body": {mark("failedsave")}}, hdr)
			os.Chmod(folder, 0o755)
			if failed.Code != http.StatusInternalServerError {
				t.Fatalf("a save into a read-only folder: %d %s", failed.Code, failed.Body.String())
			}

			// to complete, then sent to a file destination
			do("alice", "POST", fp+"/action/submit", url.Values{})
			if rec := e.do(t, "bob", "POST", fp+"/checks", url.Values{}, hdr); rec.Code != 200 {
				t.Fatalf("check %d %s", rec.Code, rec.Body.String())
			}
			e.srv.Store.WaitChecks()
			// what the AI rule found is dismissed, so the sign-off goes on
			if rec := e.do(t, "bob", "POST", fp+"/checks/dismiss", url.Values{"rule": {"ai-tone"}, "target": {"section:Impact"}, "quote": {aiQuote}, "reason": {mark("aidismiss")}}, hdr); rec.Code != 200 {
				t.Fatalf("dismiss of the AI rule's result %d %s", rec.Code, rec.Body.String())
			}
			if err := e.srv.Store.Transition("acme", dir, workflow.Clear, "", wBob); err != nil {
				t.Fatal(err)
			}
			if err := e.srv.Store.Transition("acme", dir, workflow.Approve, "", wDora); err != nil {
				t.Fatal(err)
			}
			if ref, _ := e.srv.Store.Finding("acme", dir); ref.F.Meta.Status != "complete" {
				t.Fatalf("not complete: %s", ref.F.Meta.Status)
			}
			e.exporters(t, fakePandoc)
			if rec := do("alice", "POST", "/e/acme/export", url.Values{"dest": {"docx"}, "finding": {dir}}); rec.Code != http.StatusSeeOther {
				t.Fatalf("export %d %s", rec.Code, rec.Body.String())
			}
			e.jobEnded(t, "alice")
			// and a PDF, to its download
			if rec := do("alice", "POST", "/e/acme/export", url.Values{"download": {"pdf"}, "finding": {dir}}); rec.Code != http.StatusSeeOther {
				t.Fatalf("pdf %d %s", rec.Code, rec.Body.String())
			}
			if rec := do("alice", "GET", jobDownload(t, e.jobEnded(t, "alice")), nil); rec.Code != 200 {
				t.Fatalf("pdf download %d", rec.Code)
			}

			// a token: its label, and its value as the page shows it once
			do("alice", "POST", "/settings/tokens/new", url.Values{"name": {mark("tokenlabel")}, "kind": {"mcp"}, "access": {"read"}, "engs": {"all"}, "expires": {"30"}, "password": {pw}})
			tok := secretRe.FindString(do("alice", "GET", "/settings", nil).Body.String())
			if tok == "" {
				t.Fatal("no token on the page")
			}
			marks = append(marks, tok)
			// two-factor login: the key, its sealed copy, the recovery codes and
			// what is typed as a code
			key, sealed := e.setUpPage(t, "alice")
			do("alice", "POST", "/settings/two-factor", url.Values{"setup": {sealed}, "code": {e.code(t, key)}, "password": {pw}})
			codes := recoveryRe.FindStringSubmatch(do("alice", "GET", "/settings", nil).Body.String())
			if codes == nil {
				t.Fatal("two-factor login is not on")
			}
			marks = append(append(marks, key, sealed), strings.Split(codes[1], "\n")...)
			waits := do("", "POST", "/login", url.Values{"username": {"alice"}, "password": {pw}})
			pending := cookieOf(waits, pendingCookie)
			marks = append(marks, pending)
			whdr := map[string]string{"Cookie": pendingCookie + "=" + pending}
			for _, c := range []string{mark("wrongcode"), strings.Split(codes[1], "\n")[0]} {
				e.do(t, "", "POST", "/login/code", url.Values{"code": {c}}, whdr)
			}
			if n, err := d.RecoveryLeft("alice"); err != nil || n != 9 {
				t.Fatalf("the login with a recovery code: %d left, %v", n, err)
			}
			for _, session := range e.toks {
				marks = append(marks, session)
			}

			// the background work ends: the mails, then every delivery
			e.srv.Store.WaitChecks()
			e.srv.Notifier.Wait()
			if _, err := e.srv.Webhooks.RunDue(); err != nil {
				t.Fatal(err)
			}
			if hookCalls.Load() < 2 || mails.Load() < 2 || aiCalls.Load() < 2 {
				t.Fatalf("the background paths did not run: %d deliveries, %d mails, %d AI calls", hookCalls.Load(), mails.Load(), aiCalls.Load())
			}

			// the database goes away under a request
			e.srv.Store.DB().Close()
			e.do(t, "alice", "GET", fp+"?x="+mark("afterclose"), nil, hdr)
			e.do(t, "", "POST", "/login", url.Values{"username": {"alice"}, "password": {pw}}, hdr)

			got := out.String()
			low := strings.ToLower(got)
			for _, m := range marks {
				if strings.Contains(low, strings.ToLower(m)) || strings.Contains(low, strings.ToLower(url.QueryEscape(m))) {
					t.Errorf("the log holds %q", m)
				}
			}
			// what a line may hold is there: a discarding logger does not pass
			wants := []string{`msg=request `, `user=alice`, `eng=acme`, `finding=F-002`, `msg="login failed"`, `msg="request failed"`, `route="POST /e/{eng}/f/{fid}/s/{section}"`, `status=500`, "permission denied", "git commit -q --only -- ",
				`msg="evidence purged" eng=acme finding=F-002`}
			// the background work's lines, each driven above
			jobs := []string{"check run finished", "export finished", "webhook delivered", "webhook delivery failed; it is tried again",
				"notification email sent", "notification email not sent", "ai call finished", "ai call failed", "ai call failed; it is tried again",
				"checks: an AI rule could not run; the gate stayed open", "scan imported", "scan refused"}
			for _, m := range jobs {
				wants = append(wants, `msg="`+m+`"`)
			}
			wants = append(wants, `err="SMTP 550"`, `destination=docx`, `state=done`)
			if format == logs.JSON {
				wants = []string{`"msg":"request"`, `"user":"alice"`, `"eng":"acme"`, `"finding":"F-002"`, `"msg":"login failed"`, `"msg":"request failed"`, `"route":"POST /e/{eng}/f/{fid}/s/{section}"`, `"status":500`, "permission denied", "git commit -q --only -- ",
					`"msg":"evidence purged","eng":"acme","finding":"F-002"`}
				for _, m := range jobs {
					wants = append(wants, `"msg":"`+m+`"`)
				}
				wants = append(wants, `"err":"SMTP 550"`, `"destination":"docx"`, `"state":"done"`)
			}
			for _, want := range wants {
				if !strings.Contains(got, want) {
					t.Errorf("the log lacks %s", want)
				}
			}
			// the ring is behind the same redaction: its lines (always text)
			// hold no marker either, and it kept the warnings and errors
			var kept strings.Builder
			for _, l := range ring.Lines() {
				kept.WriteString(l.Text + "\n")
			}
			lowKept := strings.ToLower(kept.String())
			for _, m := range marks {
				if strings.Contains(lowKept, strings.ToLower(m)) || strings.Contains(lowKept, strings.ToLower(url.QueryEscape(m))) {
					t.Errorf("the ring holds %q", m)
				}
			}
			for _, want := range []string{`msg="login failed"`, `msg="request failed"`, `msg="notification email not sent"`, "permission denied"} {
				if !strings.Contains(kept.String(), want) {
					t.Errorf("the ring lacks %s", want)
				}
			}
			if strings.Contains(kept.String(), `msg=request `) {
				t.Errorf("the ring holds an info line")
			}
			if t.Failed() {
				t.Logf("log:\n%s\nring:\n%s", got, kept.String())
			}
		})
	}
}
