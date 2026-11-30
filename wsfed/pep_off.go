// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//go:build !iyapep

package wsfed

// pepMissingMessage refuses a pep section in a build without the embedded
// PEP, and says how to get one.
const pepMissingMessage = "pep is configured, and this build has no embedded PEP: build with -tags " +
	pepTag + " (github.com/rcbj/iya-pep-go)"

// startPep: without the iyapep tag a pep section is refused at load, never
// ignored, because ignoring it would leave the pages it guards unguarded.
func (rp *RelyingParty) startPep() error {
	if rp.Config != nil && rp.Config.Pep != nil {
		return fail("config", pepMissingMessage)
	}
	return nil
}
