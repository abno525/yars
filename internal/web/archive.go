package web

import "html/template"

// archiveView is the read-only bar of an archived engagement: its ID, the
// Archived tag, when and by whom; directors get Reopen.
type archiveView struct {
	On        bool
	ID, By    string
	At        template.HTML // the day it was archived (timeEl)
	CanReopen bool
}

func (s *Server) archiveOf(eng string, director bool) archiveView {
	m, _ := s.Store.EngMeta(eng)
	return archiveView{On: true, ID: eng, At: day(m.ArchivedAt), By: m.ArchivedBy, CanReopen: director}
}
