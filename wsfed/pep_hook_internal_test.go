// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//go:build iyapep

package wsfed

import (
	"testing"

	pep "github.com/rcbj/iya-pep-go"
)

// pep_hook.go keeps the event type and the stream states as strings so that
// a build without the tag does not import the package; they must be its.
func TestHookConstantsAreThePackages(t *testing.T) {
	if policiesChangedEvent != pep.PoliciesChangedEvent {
		t.Fatal(policiesChangedEvent)
	}
	for mine, theirs := range map[string]pep.EventStream{
		pepStreamRequested: pep.EventStreamRequested,
		pepStreamExcluded:  pep.EventStreamExcluded,
		pepStreamDown:      pep.EventStreamDown,
	} {
		if mine != string(theirs) {
			t.Fatal(mine, theirs)
		}
	}
}
