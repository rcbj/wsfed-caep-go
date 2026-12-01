// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package demo

import (
	"strings"
	"testing"
)

func TestSectionTabsNameTheThreeSections(t *testing.T) {
	body := sectionTabs("events")
	if !strings.Contains(body, `role="tablist"`) || strings.Count(body, `role="tab"`) != 3 {
		t.Fatal(body)
	}
	if strings.Count(body, `aria-selected="true"`) != 1 || !strings.Contains(body, `href="/?tab=events"`) {
		t.Fatal(body)
	}
	none := policyFragment(nil)
	if none != "<h2>Policy enforcement</h2><p>No policy enforcement point is configured.</p>" {
		t.Fatal(none)
	}
	panel := policyFragment(map[string]any{
		"Mode": "local", "Name": "pep", "Decisions": 3, "Allowed": 2, "Refused": 1, "PolicyCount": 1,
	})
	for _, id := range []string{`id="pep-decisions"`, `id="pep-cached-policy"`, `id="pep-the-pep"`, `id="pep-control-plane"`} {
		if !strings.Contains(panel, id) {
			t.Fatalf("missing %s in %s", id, panel)
		}
	}
	if !strings.Contains(panel, "<th>Decisions</th><td>3</td>") || !strings.Contains(panel, "<th>Allowed</th><td>2</td>") || !strings.Contains(panel, "<th>Denied</th><td>1</td>") {
		t.Fatal(panel)
	}
}

func TestVerificationRowsAreTheSignal(t *testing.T) {
	app := &App{events: [][2]string{
		{"https://schemas.openid.net/secevent/ssf/event-type/verification", "v"},
		{"https://schemas.openid.net/secevent/caep/event-type/session-revoked", "s"},
	}}
	body := app.eventsPanel("sent")
	if strings.Count(body, `class="log-item"`) != 1 || !strings.Contains(body, "Ask for a verification event") {
		t.Fatal(body)
	}
	if strings.Contains(body, "verification event requested") {
		t.Fatal(body)
	}
}

func TestVerifyRequiresASession(t *testing.T) {
	app := &App{sessions: map[string]*demoSession{}}
	status, headers, _ := app.verify("")
	if status != 303 {
		t.Fatal(status)
	}
	location := ""
	for _, item := range headers {
		if item.Name == "location" {
			location = item.Value
		}
	}
	if location != "/" {
		t.Fatal(location)
	}
}
