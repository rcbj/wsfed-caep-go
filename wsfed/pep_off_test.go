// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//go:build !iyapep

package wsfed_test

import (
	"testing"

	"github.com/rcbj/wsfed-caep-go/wsfed"
)

// Without the iyapep tag a pep section is refused at load, with a message
// naming the tag, and a configuration without one works and holds no PEP.
func TestAPepSectionWithoutTheTagIsRefused(t *testing.T) {
	_, err := wsfed.Create(cfg(map[string]any{"pep": map[string]any{
		"name": "pep-demo", "assertionKey": "/nowhere/pep.pem",
	}}, nil), t.TempDir())
	rejects(t, err, "config", "-tags iyapep")
	party := mustRP(t, cfg(nil, nil))
	if party.EmbeddedPEP() != nil || party.PepStatus() != nil {
		t.Fatal("a build without the tag holds a PEP")
	}
	party.Stop()
}
