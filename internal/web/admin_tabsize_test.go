package web

import "testing"

// The admin tab bar is as on the admin boards (6.x): 180 x 44 tabs, the
// open one underlined in ink, not accent. Where seven of them do not fit
// they give way, so the page does not scroll sideways.
func TestAdminTabSize(t *testing.T) {
	css := styleSheet(t)
	css.want(t, ".atab", "width: 180px", "height: 44px", "padding: 0 20px", "flex: 0 1 180px", "min-width: 0")
	css.want(t, ".atab.on", "color: var(--ink)", "font-weight: 700", "box-shadow: inset 0 -3px 0 var(--ink)")
}
