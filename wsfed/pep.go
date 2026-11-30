// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package wsfed

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"sort"
	"strings"
	"time"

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

// wantsEvents reports whether a receiver given this PEP asks for
// pep-policies-changed: local mode, or a central Permit cache.
func wantsEvents(embedded *pep.Pep) bool {
	if embedded == nil || embedded.Config() == nil {
		return false
	}
	section := embedded.Config()
	return section.Mode == pep.ModeLocal || section.PermitCacheMS > 0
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

func preparePepSection(section map[string]any, baseDir string, signals bool, idpCA string) (*pep.Object, error) {
	raw, err := json.Marshal(section)
	if err != nil {
		return nil, failCause("config", "pep must be an object", err)
	}
	parsed, ok := pep.ParseObject(string(raw))
	if !ok || parsed == nil {
		return nil, fail("config", "pep must be an object")
	}
	if node, present := parsed.Get("assertionKey"); present {
		if !node.IsText() {
			return nil, fail("config", "pep.assertionKey must name the PEP's private key file")
		}
		path, err := assertionKeyPath(node.Str, baseDir)
		if err != nil {
			return nil, err
		}
		parsed.Set("assertionKey", pep.StringNode(path))
	}
	if !parsed.Has("signals") {
		parsed.Set("signals", pep.BoolNode(signals))
	}
	if !parsed.Has("tlsCa") && strings.Contains(idpCA, "-----BEGIN") {
		parsed.Set("tlsCa", pep.StringNode(idpCA))
	}
	return parsed, nil
}

func sessionEnded(login *Login) bool {
	if login == nil || login.SessionNotOnOrAfter == nil {
		return false
	}
	return !login.SessionNotOnOrAfter.UTC().After(time.Now().UTC())
}

func thumbprintOf(pemText string) (string, bool) {
	return pep.PEMThumbprint(pemText)
}
