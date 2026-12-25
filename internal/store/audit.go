package store

// audit writes a line on a change that is made already.
func (s *Store) audit(actor, action, target, detail string) {
	s.db.AuditLogged(s.Log(), actor, action, target, detail)
}
