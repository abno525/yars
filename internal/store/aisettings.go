package store

import (
	"cmp"
	"net/url"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/workflow"
)

// AISettings are what Admin › AI saves. Prices and limit are decimal text; ""
// is none.
type AISettings struct {
	Provider, BaseURL, Model string
	PriceIn, PriceOut        string // per million tokens
	Limit                    string
	// KeyEnc is the new key, encrypted. "" keeps the stored one while the
	// provider and address stay those it was entered for, or AI is off; for
	// others there is none until it is entered
	KeyEnc    string
	KeyEnding string // of the new key, for the audit log
}

// SetAI stores the AI settings as actor (admins only) with their line in the
// audit log, which names the address, all or none: a new address never stands
// with the old key because a save broke off.
func (s *Store) SetAI(v AISettings, actor config.User) error {
	if s.db == nil {
		return ErrNoDB
	}
	if !actor.IsAdmin {
		return &workflow.Denied{Reason: "only an admin can change the AI settings"}
	}
	was, err := s.db.Settings("ai.")
	if err != nil {
		return err
	}
	conf := s.Config().AI
	said := []string{v.Provider, plainAddress(cmp.Or(v.BaseURL, conf.BaseURL)), v.Model}
	rows := [][2]string{{db.AIProviderKey, v.Provider}, {db.AIBaseKey, v.BaseURL}, {db.AIModelKey, v.Model},
		{db.AIPriceInKey, v.PriceIn}, {db.AIPriceOutKey, v.PriceOut}, {db.AILimitKey, v.Limit}}
	now := db.AIKeyFor(conf, v.Provider, v.BaseURL)
	entered := cmp.Or(was[db.AIKeyForKey], db.AIKeyFor(conf, was[db.AIProviderKey], was[db.AIBaseKey]))
	switch {
	case v.KeyEnc != "":
		rows = append(rows, [2]string{db.AIKeyKey, v.KeyEnc}, [2]string{db.AIKeyForKey, now})
		said = append(said, "key "+v.KeyEnding)
	case was[db.AIKeyKey] == "":
	case v.Provider != config.AIOff && !db.AIKeyFits(entered, now):
		rows = append(rows, [2]string{db.AIKeyKey, ""}, [2]string{db.AIKeyForKey, ""})
		said = append(said, "key removed")
	default:
		// what the key is for, also while AI is off. Written only when it is
		// new: a key that another admin saves meanwhile brings its own
		if v.Provider != config.AIOff {
			entered = now
		}
		if entered != was[db.AIKeyForKey] {
			rows = append(rows, [2]string{db.AIKeyForKey, entered})
		}
	}
	if v.PriceIn != "" || v.PriceOut != "" {
		said = append(said, "price "+v.PriceIn+"/"+v.PriceOut)
	}
	if v.Limit != "" {
		said = append(said, "limit "+v.Limit)
	}
	return s.setSettings(actor, "settings.ai", strings.Join(strings.Fields(strings.Join(said, " ")), " "), rows...)
}

// plainAddress is an address without a login or a query, which can hold a
// secret.
func plainAddress(s string) string {
	u, err := url.Parse(s)
	if err != nil {
		return ""
	}
	u.User, u.RawQuery, u.Fragment = nil, "", ""
	return u.String()
}
