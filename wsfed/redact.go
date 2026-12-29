// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package wsfed

import "fmt"

// Redaction: the configuration holds the decryption key, the Shared Signals
// client key and the PEP section; fmt prints it, and the relying party that
// holds it, as names only, whatever the verb (%v, %+v, %#v, %s, %q). The
// in-memory tables print as [redacted].

const redacted = "[redacted]"

func (c *Resolved) String() string {
	if c == nil {
		return "wsfed.Resolved(nil)"
	}
	return "wsfed.Resolved{Realm:" + c.Realm + " ReplyURL:" + c.ReplyURL + " IdPEntityID:" + c.IdPEntityID + " keys:" + redacted + "}"
}

func (c *Resolved) GoString() string { return c.String() }

func (c *Resolved) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(c.String())) }

func (rp *RelyingParty) String() string {
	if rp == nil {
		return "wsfed.RelyingParty(nil)"
	}
	return "wsfed.RelyingParty{" + rp.Config.String() + "}"
}

func (rp *RelyingParty) GoString() string { return rp.String() }

func (rp *RelyingParty) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(rp.String())) }

func (c *MemoryReplayCache) String() string { return "wsfed.MemoryReplayCache{" + redacted + "}" }

func (c *MemoryReplayCache) GoString() string { return c.String() }

func (c *MemoryReplayCache) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(c.String())) }
