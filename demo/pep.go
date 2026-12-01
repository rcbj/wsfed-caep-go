// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//go:build iyapep

package demo

import (
	"strconv"

	pep "github.com/rcbj/iya-pep-go"
)

// The demo's protected pages, with the embedded PEP compiled in (the iyapep
// build tag; the demo image builds with it). pep_off.go is the build without.

func (a *App) pepObject() any {
	if a == nil || a.RP == nil || a.RP.Pep() == nil {
		return nil
	}
	return a.RP.Pep().Status()
}

func (a *App) enforce(sid, action, resourceType, resourceID string) (int, []header, []byte) {
	who := a.session(sid)
	if who == nil {
		page := shell("<h1>Sign in</h1><p>Sign in to continue.</p>", nil)
		return 401, []header{{"content-type", "text/html; charset=utf-8"}}, []byte(page)
	}
	access := pep.Access{}.Of(action, resourceType, resourceID)
	var decision pep.Decision
	if receiver := a.receiver(); receiver == nil {
		decision = a.RP.Decide(who, access)
	} else {
		decision = a.RP.DecideSession(receiver, sid, who, access)
	}
	var body string
	if decision.IsPermit() {
		if resourceType == "order" {
			note := ""
			if owed := decision.Obligations(); len(owed) > 0 {
				note = "<p><small>" + strconv.Itoa(len(owed)) + " obligation(s) to discharge.</small></p>"
			}
			body = "<h1>Order " + esc(resourceID) + "</h1><p>The PEP permitted <code>" + esc(action) + "</code>.</p>" + note
		} else {
			body = "<h1>Allowed</h1><p class=\"notice\">The PEP permitted it: your <code>attr1</code> is <code>abc123</code>.</p>" +
				"<p><small>The demo application's policy permits <code>read</code> on <code>attribute-protected</code> " +
				"when your directory attribute <code>attr1</code> is <code>abc123</code>. The PEP asked iya-sts's PIP for it: " +
				"it is not in your security token.</small></p>"
		}
	} else if decision.Kind() == pep.KindDeny {
		reason := esc(decision.Why())
		if resourceType == "order" {
			body = "<h1>Not allowed</h1><p class=\"problem\">The PEP denied <code>" + esc(action) + "</code> on order " + esc(resourceID) + ": " + reason + "</p>"
		} else {
			body = "<h1>Not allowed</h1><p class=\"problem\">The PEP denied it: " + reason + "</p>"
		}
	} else {
		body = "<h1>No decision</h1><p class=\"problem\">The PEP could not decide: " + esc(decision.Why()) + "</p>"
	}
	return decision.HTTPStatus(), []header{{"content-type", "text/html; charset=utf-8"}, {"cache-control", "no-store"}}, []byte(shell(body, who))
}
