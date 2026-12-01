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
