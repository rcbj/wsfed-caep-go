// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//go:build iyapep

package wsfed

import (
	"errors"
	"sort"
	"strings"

	pep "github.com/rcbj/iya-pep-go"
)

// The claim iya-sts puts the person's username in (its directory's canonical
// uid). It is the PEP subject id. nameidentifier is the opaque sub and is
// never the id.
const NameClaim = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name"

// AuthenticationMethodClaim says how the person authenticated. Its values are amr.
const AuthenticationMethodClaim = "http://schemas.microsoft.com/ws/2008/06/identity/claims/authenticationmethod"

const propertySegment = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_$@:-"

// PepSubject is the PEP subject for a validated sign-in.
//
// The id is the name claim, else the NameID. nameidentifier is never the id.
// Properties are attributes keyed by FriendlyName, else the Name's last
// segment, then acr, amr and auth_time. Empty values are skipped. No request
// header is read.
func PepSubject(login *Login) pep.Subject {
	properties := pep.NewObject()
	if login == nil {
		return pep.Subject{}.User("", properties)
	}
	names := make([]string, 0, len(login.Attributes))
	for name := range login.Attributes {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		friendly := ""
		if login.AttributeFriendlyNames != nil {
			friendly = login.AttributeFriendlyNames[name]
		}
		key := propertyName(name, friendly)
		if key == "" || properties.Has(key) {
			continue
		}
		value := propertyValue(login.Attributes[name])
		if value.Kind == pep.NodeAbsent {
			continue
		}
		properties.Set(key, value)
	}
	if login.AuthnContextClassRef != nil && *login.AuthnContextClassRef != "" {
		properties.Set("acr", pep.StringNode(*login.AuthnContextClassRef))
	}
	if login.Attributes != nil {
		methods := nonEmpty(login.Attributes[AuthenticationMethodClaim])
		if len(methods) > 0 {
			nodes := make([]pep.Node, len(methods))
			for i, method := range methods {
				nodes[i] = pep.StringNode(method)
			}
			properties.Set("amr", pep.ArrayNode(nodes))
		}
	}
	properties.Set("auth_time", pep.IntNode(login.AuthnInstant.Unix()))
	identifier := ""
	if login.Attributes != nil {
		for _, name := range login.Attributes[NameClaim] {
			if strings.TrimSpace(name) != "" {
				identifier = name
				break
			}
		}
	}
	if identifier == "" {
		identifier = login.NameID
	}
	return pep.Subject{}.User(identifier, properties)
}

func propertyName(name, friendly string) string {
	if propertySegmentOK(friendly) {
		return friendly
	}
	last := name
	if slash := strings.LastIndex(last, "/"); slash >= 0 {
		last = last[slash+1:]
	}
	if propertySegmentOK(last) {
		return last
	}
	return ""
}

func propertySegmentOK(text string) bool {
	if text == "" || len(text) > 64 {
		return false
	}
	for _, char := range text {
		if !strings.ContainsRune(propertySegment, char) {
			return false
		}
	}
	return true
}

func nonEmpty(values []string) []string {
	var kept []string
	for _, value := range values {
		if value != "" {
			kept = append(kept, value)
		}
	}
	return kept
}

func propertyValue(values []string) pep.Node {
	kept := nonEmpty(values)
	if len(kept) == 0 {
		return pep.Node{}
	}
	if len(kept) == 1 {
		return pep.StringNode(kept[0])
	}
	nodes := make([]pep.Node, len(kept))
	for i, value := range kept {
		nodes[i] = pep.StringNode(value)
	}
	return pep.ArrayNode(nodes)
}

// StatusMap is pep.Status for a health page. It holds no secret.
func StatusMap(embedded *pep.Pep) map[string]any {
	if embedded == nil {
		return nil
	}
	status := embedded.Status()
	return map[string]any{
		"name":                       status.Name,
		"mode":                       status.Mode.AsString(),
		"application":                status.Application,
		"registered":                 status.Registered,
		"running":                    status.Running,
		"holdsPolicy":                status.HoldsPolicy,
		"policyCount":                status.PolicyCount,
		"syncToken":                  status.SyncToken,
		"decisions":                  status.Decisions,
		"allowed":                    status.Allowed,
		"refused":                    status.Refused,
		"unavailable":                status.Unavailable,
		"keyThumbprint":              status.KeyThumbprint,
		"lastError":                  status.LastError,
		"pdpUrl":                     status.PDPURL,
		"eventStream":                status.EventStream.AsString(),
		"eventsReceived":             status.EventsReceived,
		"catalogueSubjectProperties": status.CatalogueSubjectProperties,
	}
}

func pepDetail(err error) string {
	var wrapped *pep.PepException
	if errors.As(err, &wrapped) && wrapped.Detail() != "" {
		return wrapped.Detail()
	}
	if err == nil {
		return "the decision failed"
	}
	text := strings.TrimSpace(err.Error())
	if text == "" {
		return "the decision failed"
	}
	return text
}

// pepGuard is iya-pep-go's PEP as EmbeddedPEP (pep_hook.go).
type pepGuard struct{ p *pep.Pep }

func (g *pepGuard) Stop() { g.p.Stop() }

func (g *pepGuard) wantsEvents() bool {
	section := g.p.Config()
	if section == nil {
		return false
	}
	return section.Mode == pep.ModeLocal || section.PermitCacheMS > 0
}

func (g *pepGuard) application() string {
	if g.p.Config() == nil {
		return ""
	}
	return g.p.Config().Application
}

func (g *pepGuard) onPolicyEvent(payload map[string]any) { g.p.OnPolicyEventMap(payload) }

func (g *pepGuard) setEventStream(state string) {
	stream := pep.EventStream(state)
	g.p.SetEventStream(&stream)
}

func (g *pepGuard) keyIs(pemText string) (bool, bool) {
	thumb, ok := pep.PEMThumbprint(pemText)
	if !ok {
		return false, false
	}
	return thumb == g.p.KeyThumbprint(), true
}

func (g *pepGuard) statusMap() map[string]any { return StatusMap(g.p) }

// Pep is the embedded PEP when the configuration has a pep section.
func (rp *RelyingParty) Pep() *pep.Pep {
	if rp == nil || rp.pep == nil {
		return nil
	}
	guard, ok := rp.pep.(*pepGuard)
	if !ok {
		return nil
	}
	return guard.p
}

// Decide asks the embedded PEP. With no pep section the answer is
// Unavailable: nothing here permits by default. A failure is Unavailable,
// never an error.
func (rp *RelyingParty) Decide(login *Login, access pep.Access) pep.Decision {
	embedded := rp.Pep()
	if embedded == nil {
		return pep.Unavailable("no pep section is configured")
	}
	return embedded.Decide(PepSubject(login), access)
}

// DecideSession is Decide for the sign-in kept under localID and tracked
// with receiver. An ended identity-provider session, or one this receiver
// is not tracking, is a Deny and the PEP is not asked.
func (rp *RelyingParty) DecideSession(receiver *SignalsReceiver, localID string, login *Login, access pep.Access) pep.Decision {
	if sessionEnded(login) {
		return pep.Deny("the identity provider's session has ended")
	}
	if receiver == nil || !receiver.IsTracked(localID) {
		return pep.Deny("no signed-in session")
	}
	return rp.Decide(login, access)
}

func (rp *RelyingParty) startPep() error {
	if rp.Config == nil || rp.Config.Pep == nil {
		return nil
	}
	issuer := ""
	if meta := rp.Idp(); meta != nil {
		issuer = meta.EntityID
	}
	cfg, err := new(pep.PepConfig).FromMap(rp.Config.Pep, issuer, rp.Config.Realm)
	if err != nil {
		return fail("config", pepDetail(err))
	}
	built, err := pep.Create(cfg)
	if err != nil {
		return fail("config", pepDetail(err))
	}
	if rp.Config.PrivateKeyPEM != "" {
		thumb, ok := pep.PEMThumbprint(rp.Config.PrivateKeyPEM)
		if !ok {
			built.Stop()
			return fail("config", "the relying party's privateKey could not be thumbprinted, so it cannot be checked against pep.assertionKey")
		}
		if thumb == built.KeyThumbprint() {
			built.Stop()
			return fail("config", "pep.assertionKey is the relying party's privateKey (its signing and decryption key); the PEP needs a key of its own")
		}
	}
	if err := built.Start(); err != nil {
		built.Stop()
		return fail("config", pepDetail(err))
	}
	rp.pep = &pepGuard{p: built}
	return nil
}
