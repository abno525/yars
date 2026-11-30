package web

import (
	"testing"

	"github.com/abno525/yars/internal/notify"
)

// The server's notifier joins an account's notices within the window into
// one mail, and its mails wait in the bounded queue: a zero left by mistake
// would send each notice on its own.
func TestServerMailBatching(t *testing.T) {
	e := setup(t)
	if n := e.srv.Notifier; n == nil || n.Batch != notify.BatchWindow || n.Queue != 0 || notify.MailQueue < 1 {
		t.Fatalf("notifier %+v", n)
	}
	// smtp.link_only is read from the config, off by default
	if n := e.srv.Notifier; n.LinkOnly == nil || n.LinkOnly() {
		t.Fatal("link_only is not wired, or on by default")
	}
}
