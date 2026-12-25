package store

import (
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
	KeyEnc                   string // the new key, encrypted; "" keeps the stored one
	KeyEnding                string // of the new key, for the audit log
}

// SetAI stores the AI settings as actor (admins only) with their line in the
// audit log, all or none: a new address never stands with the old key because
// a save broke off.
func (s *Store) SetAI(v AISettings, actor config.User) error {
	if s.db == nil {
		return ErrNoDB
	}
	if !actor.IsAdmin {
		return &workflow.Denied{Reason: "only an admin can change the AI settings"}
	}
	detail := v.Provider + " " + v.Model
	if v.KeyEnc != "" {
		detail += " key " + v.KeyEnding
	}
	if v.PriceIn != "" || v.PriceOut != "" {
		detail += " price " + v.PriceIn + "/" + v.PriceOut
	}
	if v.Limit != "" {
		detail += " limit " + v.Limit
	}
	rows := [][2]string{{db.AIProviderKey, v.Provider}, {db.AIBaseKey, v.BaseURL}, {db.AIModelKey, v.Model},
		{db.AIPriceInKey, v.PriceIn}, {db.AIPriceOutKey, v.PriceOut}, {db.AILimitKey, v.Limit}}
	if v.KeyEnc != "" {
		rows = append(rows, [2]string{db.AIKeyKey, v.KeyEnc})
	}
	return s.db.Tx(func(tx *db.Tx) error {
		for _, r := range rows {
			if err := tx.SetSetting(r[0], r[1]); err != nil {
				return err
			}
		}
		return tx.Audit(actor.Username, "settings.ai", "", strings.TrimSpace(detail))
	})
}
