package export

import (
	"errors"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// Brands and exporters ask for a director themselves, and an exporter's service
// for an admin: whoever else asks changes no file and makes no commit.
func TestSettingsAskTheirRight(t *testing.T) {
	r, err := gitrepo.Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	st := store.New(r, config.Default(), nil)
	pen, director := config.User{Username: "pen", Role: "pentester"}, config.User{Username: "dan", Role: "director"}
	boss := config.User{Username: "ann", Role: "director", IsAdmin: true}
	brand := BrandSave{Brand: Brand{ID: "acme", Name: "ACME", Cover: "#102A43", Accent: "#F26B1D"}, New: true}
	file := Exporter{ID: "html", Name: "HTML", Type: "pandoc", Format: "html", Statuses: []string{"complete"}}
	service := Exporter{ID: "jira", Name: "Jira", Type: "jira", Statuses: []string{"complete"},
		Jira: &JiraConf{BaseURL: "https://jira.example.com", Project: "SEC", IssueType: "Bug", UserEnv: "JIRA_USER", TokenEnv: "JIRA_TOKEN"}}

	if err := SaveBrand(st, brand, director); err != nil {
		t.Fatal(err)
	}
	if err := SaveExporter(st, nil, file, director); err != nil {
		t.Fatal(err)
	}
	head, err := gitrepo.ReadHead(r.Dir)
	if err != nil {
		t.Fatal(err)
	}
	other := brand
	other.ID = "other"
	for name, err := range map[string]error{
		"a brand":            SaveBrand(st, other, pen),
		"a brand's deletion": DeleteBrand(st, "acme", pen),
		"an exporter":        SaveExporter(st, &file, file, pen),
		"its deletion":       DeleteExporter(st, "html", pen),
	} {
		var no *workflow.Denied
		if !errors.As(err, &no) {
			t.Errorf("%s by a pentester: %v", name, err)
		}
	}
	var no *Refused
	if err := SaveExporter(st, nil, service, director); !errors.As(err, &no) || no.Msg != AdminOnly {
		t.Errorf("a service by a director who is no admin: %v", err)
	}
	if err := SaveBrand(st, brand, director); !errors.As(err, &no) {
		t.Errorf("an ID twice: %v", err)
	}
	stale := brand
	stale.New, stale.Base = false, "0"
	var changed *BrandChanged
	if err := SaveBrand(st, stale, director); !errors.As(err, &changed) || changed.Gone || changed.Hash == "" {
		t.Errorf("a brand saved meanwhile: %v", err)
	}
	if now, _ := gitrepo.ReadHead(r.Dir); now != head {
		t.Fatal("a refused change is committed")
	}

	if err := SaveExporter(st, nil, service, boss); err != nil {
		t.Errorf("a service by an admin: %v", err)
	}
	if err := DeleteBrand(st, "acme", director); err != nil {
		t.Error(err)
	}
	if _, err := ReadBrand(BrandsDir(r.Dir), "acme"); err == nil {
		t.Error("the deleted brand is still there")
	}
}
