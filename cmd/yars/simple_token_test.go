package main

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
)

// yars token add on a data folder of the simple workflow (its database's
// workflow setting) refuses the reviewers, submit and sign_off scopes,
// which Settings › Tokens does not offer either, and stores nothing; the
// other scopes are as before. The standard workflow keeps them.
func TestTokenAddSimpleNoReviewers(t *testing.T) {
	for _, simple := range []bool{true, false} {
		dir := t.TempDir()
		if err := cmdInit([]string{dir}); err != nil {
			t.Fatal(err)
		}
		d := openDB(t, dir)
		if simple {
			if err := d.SetSetting("workflow", config.WorkflowSimple); err != nil {
				t.Fatal(err)
			}
		}
		d.AddUser(config.User{Username: "ben", Role: "director"})
		var out bytes.Buffer
		for sc, says := range map[string]string{"reviewers": "token scope reviewers: the simple workflow has no reviewers",
			"status,reviewers": "token scope reviewers: the simple workflow has no reviewers",
			"submit":           "token scope submit: the simple workflow has no submit",
			"sign_off,approve": "token scope sign_off: the simple workflow has no sign-off"} {
			code, err := cmdToken([]string{"add", "--data", dir, "--scopes", sc, "ben"}, &out)
			if simple && (code != 1 || err == nil || err.Error() != says) {
				t.Errorf("simple %s: code %d err %v", sc, code, err)
			}
			if !simple && code != 0 {
				t.Errorf("standard %s: code %d err %v", sc, code, err)
			}
		}
		if code, err := cmdToken([]string{"add", "--data", dir, "--scopes", "status,checks,approve", "ben"}, &out); code != 0 {
			t.Fatal(code, err)
		}
		ts, _ := d.UserTokens("ben")
		var got []string
		for _, tk := range ts {
			got = append(got, strings.Join(tk.Scopes, ","))
		}
		slices.Sort(got)
		want := []string{"status,checks,approve"}
		if !simple {
			want = []string{"reviewers", "sign_off,approve", "status,checks,approve", "status,reviewers", "submit"}
		}
		if !slices.Equal(got, want) {
			t.Errorf("simple %v: tokens %v", simple, got)
		}
		if l, _ := d.AuditLog(10); simple && len(l) != 1 {
			t.Errorf("audit %+v", l)
		}
	}
	// the flag's help names the workflow without the scopes
	var help bytes.Buffer
	cmdToken([]string{"add", "-h"}, &help)
	if !strings.Contains(help.String(), "create,edit,comment,submit,sign_off,approve,status,reviewers,checks,export,engagements; the simple workflow has no submit, sign_off or reviewers)") {
		t.Fatalf("help:\n%s", help.String())
	}
}
