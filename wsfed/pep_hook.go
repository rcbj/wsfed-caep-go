// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package wsfed

import (
	"path/filepath"
	"strings"
	"time"
)

// The embedded iya-sts PEP is OPTIONAL (rcbj/iya-sts#1206). It is compiled
// only with the build tag iyapep, which is what links
// github.com/rcbj/iya-pep-go: pep.go holds it, and pep_off.go refuses a pep
// section in a build without it, as the Rust library refuses one without
// its `pep` feature. This file is what the rest of the package sees of it,
// so nothing outside pep.go names the package.

// pepTag is the build tag that compiles the embedded PEP.
const pepTag = "iyapep"

// policiesChangedEvent is the Shared Signals event that tells the PEP its
// policies changed (iya-pep-go's pep.PoliciesChangedEvent; a test holds
// the two equal).
const policiesChangedEvent = "urn:iya:sts:secevent:event-type:pep-policies-changed"

// What the host's signal stream can do for the PEP (iya-pep-go's
// pep.EventStream values).
const (
	pepStreamRequested = "requested"
	pepStreamExcluded  = "excluded"
	pepStreamDown      = "down"
)

// EmbeddedPEP is the relying party's embedded PEP as the signals receiver
// takes it (ReceiverOptions.Pep). RelyingParty.EmbeddedPEP gives it, nil
// when there is none. Only this package implements it.
type EmbeddedPEP interface {
	Stop()
	// wantsEvents: local mode, or a central Permit cache, is helped by
	// pep-policies-changed.
	wantsEvents() bool
	// application is the application the PEP is bound to.
	application() string
	onPolicyEvent(payload map[string]any)
	setEventStream(state string)
	// keyIs reports whether pemText is the PEP's assertion key, by RFC 7638
	// thumbprint; ok is false when pemText cannot be thumbprinted.
	keyIs(pemText string) (same, ok bool)
	statusMap() map[string]any
}

// EmbeddedPEP is the embedded PEP for ReceiverOptions.Pep, or nil when the
// configuration has no pep section.
func (rp *RelyingParty) EmbeddedPEP() EmbeddedPEP {
	if rp == nil || rp.pep == nil {
		return nil
	}
	return rp.pep
}

// Stop ends the embedded PEP. Safe when none was started.
func (rp *RelyingParty) Stop() {
	if rp != nil && rp.pep != nil {
		rp.pep.Stop()
	}
}

// PepStatus is the embedded PEP's status for a health page, or nil when
// there is none. It holds no secret.
func (rp *RelyingParty) PepStatus() map[string]any {
	if rp == nil || rp.pep == nil {
		return nil
	}
	return rp.pep.statusMap()
}

// assertionKeyPath drops a file: prefix. An absolute path stays, and a
// relative path is taken from the configuration's directory. The PEP reads
// the file again when the key rotates, so the key must be a file: inline PEM
// text is refused here with a configuration error, rather than reaching the
// package as a path that does not exist.
func assertionKeyPath(key, baseDir string) (string, error) {
	if strings.Contains(key, "-----BEGIN ") {
		return "", fail("config", "pep.assertionKey must be the path of the PEP's private key file, not inline PEM text; the PEP reads the file again when the key rotates")
	}
	if strings.HasPrefix(key, "file:") {
		key = key[5:]
	}
	if key == "" || filepath.IsAbs(key) {
		return key, nil
	}
	return filepath.Join(baseDir, key), nil
}

// preparePepSection is a copy of the section with the key's path resolved,
// and signals and tlsCa inherited when it names neither.
func preparePepSection(section map[string]any, baseDir string, signals bool, idpCA string) (map[string]any, error) {
	prepared := make(map[string]any, len(section)+2)
	for key, value := range section {
		prepared[key] = value
	}
	if value, present := prepared["assertionKey"]; present {
		text, ok := value.(string)
		if !ok {
			return nil, fail("config", "pep.assertionKey must name the PEP's private key file")
		}
		path, err := assertionKeyPath(text, baseDir)
		if err != nil {
			return nil, err
		}
		prepared["assertionKey"] = path
	}
	if _, present := prepared["signals"]; !present {
		prepared["signals"] = signals
	}
	if _, present := prepared["tlsCa"]; !present && strings.Contains(idpCA, "-----BEGIN") {
		prepared["tlsCa"] = idpCA
	}
	return prepared, nil
}

func sessionEnded(login *Login) bool {
	if login == nil || login.SessionNotOnOrAfter == nil {
		return false
	}
	return !login.SessionNotOnOrAfter.UTC().After(time.Now().UTC())
}
