package web

import "html/template"

// archiveView is the read-only bar of an archived engagement: its ID, the
// Archived tag, when and by whom, and when the retention deletes it; directors
// get Reopen.
type archiveView struct {
	On        bool
	ID, By    string
	At        template.HTML // the day it was archived (timeEl)
	Deletes   template.HTML // the day from which the daily run deletes it; "" is never
	CanReopen bool
}

func (s *Server) archiveOf(eng string, director bool) archiveView {
	m, _ := s.Store.EngMeta(eng)
	dates, _ := s.Store.DeleteDates()
	return archiveView{On: true, ID: eng, At: day(m.ArchivedAt), By: m.ArchivedBy, Deletes: timeEl(dates[eng], shapeDay), CanReopen: director}
}
