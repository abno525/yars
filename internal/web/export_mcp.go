package web

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/mcp"
	"github.com/abno525/yars/internal/store"
)

// mcpExports are the exports of the MCP endpoint: jobs of the calling account,
// under the rules of the Export page's own and shown in its slot.
type mcpExports struct{ s *Server }

// MCPExports is what the MCP endpoint's export tools work with.
func (s *Server) MCPExports() mcp.Exports { return mcpExports{s} }

// mcpDownload starts the ID of a built-in download over MCP, as in the export
// history: a destination may be named pdf or docx too, and none has a colon.
const mcpDownload = "download:"

// Destinations is what the Export page offers, but the Full export: it can hold
// gigabytes, and a job keeps its file in memory.
func (x mcpExports) Destinations(_ config.User, engID string) ([]mcp.Destination, error) {
	s := x.s
	eng, err := s.Store.Engagement(engID)
	if err != nil {
		return nil, err
	}
	noPandoc := s.Export == nil || s.Export.PandocPath == ""
	var out []mcp.Destination
	for _, d := range downloads {
		if d.ID != "full" {
			out = append(out, mcp.Destination{ID: mcpDownload + d.ID, Name: d.Name, Kind: mcp.KindDownload, Off: s.downloadOff(d)})
		}
	}
	es, _ := s.exporters()
	for _, ex := range es {
		out = append(out, mcp.Destination{ID: ex.ID, Name: ex.Name, Kind: mcp.KindSend, Statuses: ex.Statuses, Marks: ex.Marks(),
			Off: eng.Archived || (ex.Type == "pandoc" && noPandoc)})
	}
	return out, nil
}

// Start checks an export as a press on the Export page is checked and runs it
// as a job. Every export over MCP is one, also those the website makes in the
// request: a send to a service, a script's file, the ZIP, a data file. None lists withdrawn
// findings: that is ticked on the website.
func (x mcpExports) Start(u config.User, engID, dest string, dirs []string) (string, error) {
	s := x.s
	ds, err := x.Destinations(u, engID)
	if err != nil {
		return "", err
	}
	i := slices.IndexFunc(ds, func(d mcp.Destination) bool { return d.ID == dest })
	if i < 0 {
		return "", mcp.Refuse("invalid", "unknown destination "+strconv.Quote(dest))
	}
	d := ds[i]
	send := d.Kind == mcp.KindSend
	if send && s.Store.Archived(engID) {
		return "", store.ErrArchived
	}
	if d.Off {
		return "", mcp.Refuse("not_allowed", "exporting is not set up on this server")
	}
	refs, msg := s.picked(engID, dirs, d.Statuses)
	if msg != "" {
		return "", mcp.Refuse("invalid", msg)
	}
	var work jobWork
	file, statuses := true, exportable // what lacks asks of a file
	if send {
		if msg := s.maySend(u, engID, refs); msg != "" {
			return "", mcp.Refuse("not_allowed", msg)
		}
		es, _ := s.exporters()
		ex, ok := findExporter(es, dest)
		if !ok { // deleted meanwhile
			return "", mcp.Refuse("invalid", "unknown destination "+strconv.Quote(dest))
		}
		file, statuses = !ex.Service(), ex.Statuses
		work = jobWork{name: ex.Name, dest: ex.ID, pdf: ex.PDF(), service: ex.Service(), build: s.sendJob(u, engID, ex, ticks{Findings: dirsOf(refs)}, nil)}
	} else {
		dl := dest[len(mcpDownload):]
		work = jobWork{name: d.Name, dest: dest, pdf: dl == "pdf", build: s.downloadJob(u, engID, dl, ticks{Findings: dirsOf(refs)})}
	}
	if file {
		if msg := s.lacks(engID, refs, statuses, false); msg != "" {
			return "", mcp.Refuse("invalid", msg)
		}
	}
	tok, err := s.reserveJobFor(u.Username, engID, work.name)
	if err != nil { // one of theirs runs, the server's are full or it stops
		return "", mcp.Refuse("busy", err.Error())
	}
	s.runJob(tok, u.Username, engID, work)
	return tok, nil
}

// Job is u's job tok under engID ("" the newest). What it sent is read from the
// export history: its row says of each finding what the result page says. Beside
// a send to a service it names the findings that cannot be read, as that page
// does.
func (x mcpExports) Job(u config.User, engID, tok string) (mcp.ExportJob, bool) {
	s := x.s
	var it cachedExport
	var ok bool
	if tok == "" {
		tok, it, ok = s.exports.latest(u.Username, engID)
	} else {
		it, ok = s.exports.job(u.Username, engID, tok)
	}
	if !ok || s.noEngagement(engID) {
		return mcp.ExportJob{}, false
	}
	j := mcp.ExportJob{ID: tok, State: it.state, File: it.Filename, Size: int64(len(it.Data)), Reason: it.reason}
	if it.sent != nil {
		j.Unreadable = s.unreadable(engID)
	}
	if it.row == 0 {
		return j, true
	}
	rec, ok, err := s.Store.DB().Export(it.row)
	if err != nil {
		s.log().Error("export: a job's history entry is not read", "eng", engID, "user", u.Username, "err", err)
	}
	if ok && !strings.HasPrefix(rec.Destination, mcpDownload) {
		for _, i := range itemsOf(rec) {
			j.Sent = append(j.Sent, mcp.SentFinding{ID: i.ID, URL: i.URL, Error: i.Error, Note: i.Note, OK: i.OK, Marked: i.Marked})
		}
	}
	return j, true
}

// SendFile sends the file of u's job tok under engID as the Export page's
// Download does.
func (x mcpExports) SendFile(w http.ResponseWriter, u config.User, engID, tok string) bool {
	return x.s.sendKept(w, u, engID, tok)
}

// jobUser reads u's account again when its job leaves the queue: it must be
// there, not disabled, and still open eng. A job a token started needs that
// token too, as a call over MCP does; what the job writes keeps its number.
func (s *Server) jobUser(u config.User, eng string) (config.User, error) {
	now, ok, err := s.Auth.Account(u.Username)
	if err != nil {
		return config.User{}, err
	}
	if !ok || !s.Store.CanSee(now, eng) {
		return config.User{}, jobRefusal("your account no longer opens this engagement")
	}
	if u.Token != 0 {
		tokens, err := s.Store.DB().UserTokens(u.Username)
		if err != nil {
			return config.User{}, err
		}
		if now.MustChange || !slices.ContainsFunc(tokens, func(t db.TokenInfo) bool { return t.ID == u.Token && t.Valid(time.Now()) }) {
			return config.User{}, jobRefusal("the token no longer works")
		}
	}
	now.Token = u.Token
	return now, nil
}
