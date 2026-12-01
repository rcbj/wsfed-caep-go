// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//go:build !iyapep

package demo

// A demo built without the iyapep tag has no PEP: its protected pages are
// 403, and a pep section in its configuration is refused at load.

func (a *App) pepObject() any { return nil }

func (a *App) enforce(sid, action, resourceType, resourceID string) (int, []header, []byte) {
	who := a.session(sid)
	if who == nil {
		page := shell("<h1>Sign in</h1><p>Sign in to continue.</p>", nil)
		return 401, []header{{"content-type", "text/html; charset=utf-8"}}, []byte(page)
	}
	body := "<h1>No decision</h1><p class=\"problem\">The PEP could not decide: this build has no embedded PEP.</p>"
	return 403, []header{{"content-type", "text/html; charset=utf-8"}, {"cache-control", "no-store"}}, []byte(shell(body, who))
}
