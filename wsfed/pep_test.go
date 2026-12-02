// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//go:build iyapep

package wsfed_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	pep "github.com/rcbj/iya-pep-go"
	"github.com/rcbj/wsfed-caep-go/stubidp"
	"github.com/rcbj/wsfed-caep-go/wsfed"
)

const readOnlyPolicy = `<Policy xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" PolicyId="orders" Version="1.0" RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit"><Target/><Rule RuleId="read" Effect="Permit"><Target><AnyOf><AllOf><Match MatchId="urn:oasis:names:tc:xacml:1.0:function:string-equal"><AttributeValue DataType="http://www.w3.org/2001/XMLSchema#string">read</AttributeValue><AttributeDesignator Category="urn:oasis:names:tc:xacml:3.0:attribute-category:action" AttributeId="urn:oasis:names:tc:xacml:1.0:action:action-id" DataType="http://www.w3.org/2001/XMLSchema#string" MustBePresent="false"/></Match></AllOf></AnyOf></Target></Rule></Policy>`

func writeECKey(t *testing.T, name string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), name)
	block := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := os.WriteFile(path, block, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeText(t *testing.T, name, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func pepSection(key string, extra map[string]any) map[string]any {
	section := map[string]any{
		"name":                "pep-demo",
		"assertionKey":        key,
		"timeoutMs":           500,
		"pollIntervalMs":      60000,
		"fallbackPollMs":      60000,
		"heartbeatIntervalMs": 60000,
	}
	for name, value := range extra {
		section[name] = value
	}
	return section
}

func prop(t *testing.T, subject pep.Subject, key string) pep.Node {
	t.Helper()
	node, ok := subject.Properties.Get(key)
	if !ok {
		t.Fatalf("missing %s", key)
	}
	return node
}

func TestPepSubjectUsesTheNameClaimAndDropsTheOpaqueIdentifier(t *testing.T) {
	login := &wsfed.Login{
		NameID: "alice",
		Attributes: map[string][]string{
			wsfed.NameClaim:               {"alice"},
			wsfed.DefaultSubjectAttribute: {"urn:uuid:alice"},
		},
	}
	subject := wsfed.PepSubject(login)
	if subject.ID != "alice" || subject.Kind != "user" {
		t.Fatal(subject.ID, subject.Kind)
	}
	if prop(t, subject, "nameidentifier").Str != "urn:uuid:alice" || subject.ID == prop(t, subject, "nameidentifier").Str {
		t.Fatal(subject)
	}
}

func TestAnEmptyNameClaimFallsThroughToTheNameID(t *testing.T) {
	login := &wsfed.Login{
		NameID:     "from-nameid",
		Attributes: map[string][]string{wsfed.NameClaim: {"", "  "}},
	}
	if wsfed.PepSubject(login).ID != "from-nameid" {
		t.Fatal(wsfed.PepSubject(login).ID)
	}
}

func TestPepPropertiesUseFriendlyNameThenTheLastSegment(t *testing.T) {
	acr := "urn:example:acr"
	login := &wsfed.Login{
		NameID: "alice", AuthnContextClassRef: &acr,
		AuthnInstant: time.Unix(1_700_000_000, 0).UTC(),
		Attributes: map[string][]string{
			"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress": {"alice@example.com"},
			"urn:oid:0.9.2342.19200300.100.1.1":                                  {"dropped"},
			"http://example.test/role":                                           {"one", "", "two"},
			"http://example.test/z-first":                                        {"later"},
			"http://example.test/a-first":                                        {"earlier"},
			"http://example.test/acr":                                            {"from-attribute"},
			wsfed.AuthenticationMethodClaim:                                      {"pwd", ""},
		},
		AttributeFriendlyNames: map[string]string{
			"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress": "mail",
			"http://example.test/z-first":                                        "shared",
			"http://example.test/a-first":                                        "shared",
		},
	}
	subject := wsfed.PepSubject(login)
	if prop(t, subject, "mail").Str != "alice@example.com" {
		t.Fatal(prop(t, subject, "mail").Str)
	}
	if _, ok := subject.Properties.Get("emailaddress"); ok {
		t.Fatal("emailaddress")
	}
	if _, ok := subject.Properties.Get("0.9.2342.19200300.100.1.1"); ok {
		t.Fatal("oid")
	}
	role := prop(t, subject, "role")
	if !role.IsArray() || len(role.Arr) != 2 || role.Arr[0].Str != "one" || role.Arr[1].Str != "two" {
		t.Fatal(role)
	}
	if prop(t, subject, "shared").Str != "earlier" {
		t.Fatal(prop(t, subject, "shared").Str)
	}
	if prop(t, subject, "acr").Str != "urn:example:acr" {
		t.Fatal(prop(t, subject, "acr").Str)
	}
	amr := prop(t, subject, "amr")
	if !amr.IsArray() || len(amr.Arr) != 1 || amr.Arr[0].Str != "pwd" {
		t.Fatal(amr)
	}
	authTime, ok := prop(t, subject, "auth_time").AsInt()
	if !ok || authTime != 1_700_000_000 {
		t.Fatal(prop(t, subject, "auth_time"))
	}
}

func TestASingleAuthenticationMethodIsStillAnArray(t *testing.T) {
	login := &wsfed.Login{Attributes: map[string][]string{wsfed.AuthenticationMethodClaim: {"pwd"}}}
	subject := wsfed.PepSubject(login)
	amr := prop(t, subject, "amr")
	if !amr.IsArray() || len(amr.Arr) != 1 || amr.Arr[0].Str != "pwd" {
		t.Fatal(amr)
	}
}

func TestNoPepSectionIsUnavailable(t *testing.T) {
	party := mustRP(t, cfg(nil, nil))
	defer party.Stop()
	decision := party.Decide(&wsfed.Login{NameID: "alice"}, pep.Access{}.Of("read", "order", "42"))
	if decision.Kind() != pep.KindUnavailable || decision.HTTPStatus() != 403 || !strings.Contains(decision.Why(), "no pep section is configured") {
		t.Fatal(decision.Kind(), decision.HTTPStatus(), decision.Why())
	}
}

func TestASessionThatEndedOrIsUntrackedIsDenied(t *testing.T) {
	party := mustRP(t, cfg(nil, nil))
	defer party.Stop()
	receiver, err := wsfed.NewSignalsReceiver("http://127.0.0.1:9", func([]string, *wsfed.SignalEvent) error { return nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	login := &wsfed.Login{NameID: "alice"}
	receiver.Track("local", login, nil)
	past := time.Now().UTC().Add(-5 * time.Second)
	endedLogin := &wsfed.Login{NameID: "alice", SessionNotOnOrAfter: &past}
	ended := party.DecideSession(receiver, "local", endedLogin, pep.Access{}.Of("read", "order", "42"))
	if ended.Kind() != pep.KindDeny || ended.HTTPStatus() != 403 || !strings.Contains(ended.Why(), "session has ended") {
		t.Fatal(ended.Kind(), ended.Why())
	}
	missing := party.DecideSession(receiver, "other", login, pep.Access{}.Of("read", "order", "42"))
	if missing.Kind() != pep.KindDeny || !strings.Contains(missing.Why(), "no signed-in session") {
		t.Fatal(missing.Kind(), missing.Why())
	}
	if !receiver.IsTracked("local") {
		t.Fatal("tracked session was dropped")
	}
}

func TestPepMustBeAnObject(t *testing.T) {
	_, err := wsfed.Create(cfg(map[string]any{"pep": "local"}, nil), t.TempDir())
	rejects(t, err, "config", "pep must be an object")
}

func TestThePepKeyMustDifferFromTheRelyingPartyKey(t *testing.T) {
	key := writeText(t, "same.pem", stubidp.RPKey)
	_, err := wsfed.Create(cfg(map[string]any{"pep": pepSection(key, nil)}, nil), filepath.Dir(key))
	rejects(t, err, "config", "pep.assertionKey is the relying party's privateKey")
}

func TestAnInlinePemPepKeyIsRefusedAsConfiguration(t *testing.T) {
	_, err := wsfed.Create(cfg(map[string]any{"pep": pepSection(stubidp.IdPKey, nil)}, nil), t.TempDir())
	rejects(t, err, "config", "pep.assertionKey must be the path of the PEP's private key file, not inline PEM text")
	_, err = wsfed.Create(cfg(map[string]any{"pep": pepSection("file:"+stubidp.IdPKey, nil)}, nil), t.TempDir())
	rejects(t, err, "config", "pep.assertionKey must be the path of the PEP's private key file, not inline PEM text")
}

func TestAPepKeyThatCannotBeThumbprintedIsRefused(t *testing.T) {
	key := writeText(t, "garbage.pem", "not a key\n")
	_, err := wsfed.Create(cfg(map[string]any{"pep": pepSection(key, map[string]any{
		"mode": "central", "pdpUrl": "http://127.0.0.1:9",
	})}, nil), filepath.Dir(key))
	if err == nil {
		t.Fatal("garbage key was accepted")
	}
	if strings.Contains(err.Error(), "is the relying party's privateKey") {
		t.Fatal(err)
	}
}

func TestASectionWithoutAModeIsLocal(t *testing.T) {
	key := writeText(t, "pep.pem", stubidp.IdPKey)
	party, err := wsfed.Create(cfg(map[string]any{
		"idpCa": stubidp.IdPCert,
		"pep":   pepSection(key, nil),
	}, nil), filepath.Dir(key))
	if err != nil {
		t.Fatal(err)
	}
	defer party.Stop()
	section := party.Pep().Config()
	if section.Mode != pep.ModeLocal || section.PDPURL != stubidp.IdPEntity || section.Application != stubidp.Realm {
		t.Fatalf("%s %s %s", section.Mode, section.PDPURL, section.Application)
	}
	if !strings.HasSuffix(section.AssertionKey, "pep.pem") || !strings.Contains(section.TLSCA, "BEGIN") || !section.Signals {
		t.Fatalf("%s signals=%v ca=%s", section.AssertionKey, section.Signals, section.TLSCA)
	}
	if !party.Pep().Status().Running {
		t.Fatal(party.Pep().Status().LastError)
	}
}

func TestTheReceiverRefusesATlsClientKeyThatIsThePepKey(t *testing.T) {
	pdp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer pdp.Close()
	key := writeText(t, "pep.pem", stubidp.IdPKey)
	party, err := wsfed.Create(cfg(map[string]any{"pep": pepSection(key, map[string]any{
		"mode": "central", "pdpUrl": pdp.URL, "timeoutMs": 200,
	})}, nil), filepath.Dir(key))
	if err != nil {
		t.Fatal(err)
	}
	defer party.Stop()
	_, err = wsfed.NewSignalsReceiver("http://127.0.0.1:9", func([]string, *wsfed.SignalEvent) error { return nil }, &wsfed.ReceiverOptions{
		TLS: &wsfed.TLSConfig{Key: stubidp.IdPKey, Cert: stubidp.IdPCert},
		Pep: party.EmbeddedPEP(),
	})
	rejects(t, err, "config", "the receiver's TLS client key is pep.assertionKey")
	if party.Pep().Config().Mode != pep.ModeCentral {
		t.Fatal(party.Pep().Config().Mode)
	}
	_, err = wsfed.NewSignalsReceiver("http://127.0.0.1:9", func([]string, *wsfed.SignalEvent) error { return nil }, &wsfed.ReceiverOptions{
		TLS: &wsfed.TLSConfig{Key: "not a key\n"},
		Pep: party.EmbeddedPEP(),
	})
	rejects(t, err, "config", "could not be thumbprinted")
}

type ordersPDP struct {
	server      *httptest.Server
	mu          sync.Mutex
	policiesUp  bool
	policies    int
	evaluations int
}

func newOrdersPDP(t *testing.T) *ordersPDP {
	t.Helper()
	pdp := &ordersPDP{}
	pdp.server = httptest.NewServer(http.HandlerFunc(pdp.serve))
	return pdp
}

func (p *ordersPDP) close() { p.server.Close() }

func (p *ordersPDP) serve(w http.ResponseWriter, r *http.Request) {
	auth := r.Header.Get("Authorization")
	if r.URL.Path != "/oauth2/token" && !strings.HasPrefix(auth, "DPoP ") {
		writeJSON(w, 401, map[string]any{"error": "invalid_token"})
		return
	}
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/oauth2/token":
		writeJSON(w, 200, map[string]any{"access_token": "pep-token", "token_type": "DPoP", "expires_in": 300})
	case r.Method == http.MethodPost && r.URL.Path == "/xacml/pep/register":
		writeJSON(w, 201, map[string]any{"registered": true})
	case r.Method == http.MethodPost && r.URL.Path == "/xacml/pep/heartbeat":
		writeJSON(w, 200, map[string]any{"acknowledged": true, "current": true})
	case r.Method == http.MethodGet && r.URL.Path == "/xacml/pep/authzen-catalogue":
		writeJSON(w, 200, map[string]any{
			"syncToken": "c1",
			"rows":      []any{map[string]any{"object": "subject", "property": "acr", "attributeId": "urn:example:acr"}},
			"settings":  map[string]any{"obligationsProfile": false},
		})
	case r.Method == http.MethodGet && r.URL.Path == "/xacml/pep/policies":
		p.mu.Lock()
		p.policies++
		up := p.policiesUp
		p.mu.Unlock()
		if !up {
			writeJSON(w, 503, map[string]any{"error": "server_error"})
			return
		}
		writeJSON(w, 200, map[string]any{
			"syncToken": "p1", "root": "orders", "withheld": []any{}, "note": "",
			"policies": []any{map[string]any{
				"name": "orders", "policyId": "orders", "kind": "Policy", "version": "1.0",
				"isRoot": true, "description": "", "document": readOnlyPolicy,
				"combiningAlgId": "urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit",
			}},
		})
	case r.Method == http.MethodPost && r.URL.Path == "/admin-api/pep-audit":
		writeJSON(w, 200, map[string]any{"acknowledged": 0})
	case r.Method == http.MethodPost && r.URL.Path == "/access/v1/evaluation":
		p.mu.Lock()
		p.evaluations++
		p.mu.Unlock()
		writeJSON(w, 200, map[string]any{"decision": true})
	default:
		writeJSON(w, 404, map[string]any{"error": "not_found"})
	}
}

func TestLocalModeFailsClosedThenDecidesInProcess(t *testing.T) {
	pdp := newOrdersPDP(t)
	defer pdp.close()
	key := writeECKey(t, "pep.pem")
	party, err := wsfed.Create(cfg(map[string]any{
		"signals": false,
		"pep": pepSection(key, map[string]any{
			"mode": "local", "signals": false, "pollIntervalMs": 1000, "pdpUrl": pdp.server.URL,
		}),
	}, nil), filepath.Dir(key))
	if err != nil {
		t.Fatal(err)
	}
	defer party.Stop()
	login := &wsfed.Login{NameID: "alice"}
	first := party.Decide(login, pep.Access{}.Of("read", "order", "42"))
	if first.Kind() != pep.KindUnavailable {
		t.Fatal(first.Kind(), first.Why())
	}
	pdp.mu.Lock()
	pdp.policiesUp = true
	pdp.mu.Unlock()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) && !party.Pep().Status().HoldsPolicy {
		time.Sleep(100 * time.Millisecond)
	}
	if !party.Pep().Status().HoldsPolicy {
		t.Fatal(party.Pep().Status().LastError)
	}
	if !party.Decide(login, pep.Access{}.Of("read", "order", "42")).IsPermit() {
		t.Fatal("read")
	}
	write := party.Decide(login, pep.Access{}.Of("write", "order", "42"))
	if write.Kind() != pep.KindDeny || write.HTTPStatus() != 403 {
		t.Fatal(write.Kind(), write.HTTPStatus(), write.Why())
	}
	pdp.mu.Lock()
	defer pdp.mu.Unlock()
	if pdp.evaluations != 0 || pdp.policies == 0 {
		t.Fatal(pdp.evaluations, pdp.policies)
	}
}

type txStub struct {
	server      *httptest.Server
	mu          sync.Mutex
	key         *rsa.PrivateKey
	jwk         map[string]any
	streams     []map[string]any
	queue       map[string]string
	adds        []map[string]any
	removes     []map[string]any
	patches     []map[string]any
	subjects    bool
	patchStatus int
	addStatus   int
	pollStatus  int
	created     int
	polls       int
}

func newTx(t *testing.T) *txStub {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	stub := &txStub{key: key, jwk: jwkOf(key, "k1"), queue: map[string]string{}, subjects: true}
	stub.server = httptest.NewServer(http.HandlerFunc(stub.serve))
	t.Cleanup(stub.server.Close)
	return stub
}

func (s *txStub) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := readBody(r)
	var parsed map[string]any
	_ = json.Unmarshal(body, &parsed)
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case r.URL.Path == "/.well-known/ssf-configuration":
		doc := map[string]any{
			"issuer": s.server.URL, "jwks_uri": s.server.URL + "/jwks",
			"configuration_endpoint":     s.server.URL + "/ssf/stream",
			"delivery_methods_supported": []string{"urn:ietf:rfc:8936"},
		}
		if s.subjects {
			doc["add_subject_endpoint"] = s.server.URL + "/ssf/add"
			doc["remove_subject_endpoint"] = s.server.URL + "/ssf/remove"
		}
		writeJSON(w, 200, doc)
	case r.URL.Path == "/jwks":
		writeJSON(w, 200, map[string]any{"keys": []any{s.jwk}})
	case r.URL.Path == "/ssf/stream" && r.Method == http.MethodGet:
		writeJSON(w, 200, s.streams)
	case r.URL.Path == "/ssf/stream" && r.Method == http.MethodPost:
		s.created++
		delivery, _ := parsed["delivery"].(map[string]any)
		stream := map[string]any{
			"stream_id": "s1", "iss": s.server.URL, "aud": "my-app",
			"delivery":         map[string]any{"method": delivery["method"], "endpoint_url": s.server.URL + "/ssf/poll/s1"},
			"events_requested": parsed["events_requested"],
			"events_delivered": parsed["events_requested"],
		}
		s.streams = append(s.streams, stream)
		writeJSON(w, 201, stream)
	case r.URL.Path == "/ssf/stream" && r.Method == http.MethodPatch:
		s.patches = append(s.patches, parsed)
		if s.patchStatus != 0 {
			writeJSON(w, s.patchStatus, map[string]any{"error": "no"})
			return
		}
		updated := map[string]any{}
		for name, value := range s.streams[0] {
			updated[name] = value
		}
		updated["events_requested"] = parsed["events_requested"]
		updated["events_delivered"] = parsed["events_requested"]
		s.streams[0] = updated
		writeJSON(w, 200, updated)
	case r.URL.Path == "/ssf/add":
		s.adds = append(s.adds, parsed)
		status := s.addStatus
		if status == 0 {
			status = 200
		}
		writeJSON(w, status, map[string]any{"ok": status < 300})
	case r.URL.Path == "/ssf/remove":
		s.removes = append(s.removes, parsed)
		writeJSON(w, 200, map[string]any{"ok": true})
	case strings.HasPrefix(r.URL.Path, "/ssf/poll/"):
		s.polls++
		if s.pollStatus != 0 {
			writeJSON(w, s.pollStatus, map[string]any{"error": "down"})
			return
		}
		writeJSON(w, 200, map[string]any{"sets": s.queue, "moreAvailable": false})
		s.queue = map[string]string{}
	default:
		writeJSON(w, 404, map[string]any{"err": "not found"})
	}
}

func (s *txStub) put(jti, eventType string, body map[string]any) {
	payload := map[string]any{
		"iss": s.server.URL, "aud": "my-app", "jti": jti, "iat": 1,
		"events": map[string]any{eventType: body},
	}
	s.mu.Lock()
	s.queue[jti] = signJWS(payload, s.key, nil)
	s.mu.Unlock()
}

func quietParty(t *testing.T, mode string, extra map[string]any) *wsfed.RelyingParty {
	t.Helper()
	pdp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/oauth2/token" {
			writeJSON(w, 200, map[string]any{"access_token": "t", "token_type": "DPoP", "expires_in": 300})
			return
		}
		if r.URL.Path == "/xacml/pep/register" {
			writeJSON(w, 201, map[string]any{"registered": true})
			return
		}
		writeJSON(w, 503, map[string]any{"error": "later"})
	}))
	t.Cleanup(pdp.Close)
	key := writeECKey(t, "pep.pem")
	section := pepSection(key, map[string]any{"mode": mode, "pdpUrl": pdp.URL, "signals": false, "timeoutMs": 200})
	for name, value := range extra {
		section[name] = value
	}
	party, err := wsfed.Create(cfg(map[string]any{"signals": false, "pep": section}, nil), filepath.Dir(key))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(party.Stop)
	return party
}

func TestTheReceiverAddsTheApplicationAndThePersonAndRemovesTheLastSignIn(t *testing.T) {
	stub := newTx(t)
	party := quietParty(t, "local", nil)
	receiver, err := wsfed.NewSignalsReceiver(stub.server.URL, func([]string, *wsfed.SignalEvent) error { return nil }, &wsfed.ReceiverOptions{
		PollIntervalMs: 60000, Pep: party.EmbeddedPEP(), Log: &memLog{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Stop()
	if err := receiver.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	stub.mu.Lock()
	if len(stub.adds) != 1 {
		t.Fatal(stub.adds)
	}
	subject, _ := stub.adds[0]["subject"].(map[string]any)
	if subject["format"] != "opaque" || subject["id"] != stubidp.Realm {
		t.Fatal(stub.adds[0])
	}
	asked, _ := stub.streams[0]["events_requested"].([]any)
	stub.mu.Unlock()
	if !containsString(receiver.EventsRequested(), pep.PoliciesChangedEvent) || !containsAnyText(asked, pep.PoliciesChangedEvent) {
		t.Fatal(receiver.EventsRequested())
	}
	login := loginOf("alice", "sess")
	receiver.Track("one", login, nil)
	receiver.Track("two", login, nil)
	receiver.Untrack("one")
	stub.mu.Lock()
	removed := len(stub.removes)
	stub.mu.Unlock()
	if removed != 0 {
		t.Fatal(removed)
	}
	receiver.Untrack("two")
	stub.mu.Lock()
	defer stub.mu.Unlock()
	if len(stub.removes) != 1 {
		t.Fatal(stub.removes)
	}
	gone, _ := stub.removes[0]["subject"].(map[string]any)
	if gone["format"] != "iss_sub" || gone["sub"] != "urn:uuid:alice" || gone["iss"] != stub.server.URL {
		t.Fatal(stub.removes[0])
	}
	health := receiver.SubjectsHealth()
	if health.Added < 2 || health.Removed != 1 || health.Failed != 0 {
		t.Fatal(health)
	}
}

func TestARefusedSubjectCallIsCountedAndDoesNotFailTheSignIn(t *testing.T) {
	stub := newTx(t)
	party := quietParty(t, "local", nil)
	receiver, err := wsfed.NewSignalsReceiver(stub.server.URL, func([]string, *wsfed.SignalEvent) error { return nil }, &wsfed.ReceiverOptions{
		PollIntervalMs: 60000, Pep: party.EmbeddedPEP(), Log: &memLog{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Stop()
	if err := receiver.Start(); err != nil {
		t.Fatal(err)
	}
	stub.mu.Lock()
	stub.addStatus = 403
	stub.mu.Unlock()
	receiver.Track("one", loginOf("alice", "sess"), nil)
	if receiver.SubjectsHealth().Refused != 1 {
		t.Fatal(receiver.SubjectsHealth())
	}
	stub.mu.Lock()
	stub.addStatus = 500
	stub.mu.Unlock()
	receiver.Track("two", loginOf("bob", "sess2"), nil)
	health := receiver.SubjectsHealth()
	if health.Failed != 1 || health.Refused != 1 {
		t.Fatal(health)
	}
}

func TestSubjectCallsAreSkippedWhenTheTransmitterHasNoEndpoint(t *testing.T) {
	stub := newTx(t)
	stub.mu.Lock()
	stub.subjects = false
	stub.mu.Unlock()
	party := quietParty(t, "local", nil)
	receiver, err := wsfed.NewSignalsReceiver(stub.server.URL, func([]string, *wsfed.SignalEvent) error { return nil }, &wsfed.ReceiverOptions{
		PollIntervalMs: 60000, Pep: party.EmbeddedPEP(), Log: &memLog{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Stop()
	if err := receiver.Start(); err != nil {
		t.Fatal(err)
	}
	receiver.Track("one", loginOf("alice", "sess"), nil)
	receiver.Untrack("one")
	health := receiver.SubjectsHealth()
	if health.Added != 0 || health.Removed != 0 || health.Failed != 0 {
		t.Fatal(health)
	}
}

func TestAReusedStreamGetsThePolicyEventAndARefusalStillStarts(t *testing.T) {
	stub := newTx(t)
	stub.mu.Lock()
	stub.streams = []map[string]any{{
		"stream_id": "old", "iss": stub.server.URL, "aud": "my-app",
		"delivery":         map[string]any{"method": "urn:ietf:rfc:8936", "endpoint_url": stub.server.URL + "/ssf/poll/old"},
		"events_requested": []any{"https://schemas.openid.net/secevent/caep/event-type/session-revoked"},
		"events_delivered": []any{"https://schemas.openid.net/secevent/caep/event-type/session-revoked"},
	}}
	stub.mu.Unlock()
	party := quietParty(t, "local", nil)
	receiver, err := wsfed.NewSignalsReceiver(stub.server.URL, func([]string, *wsfed.SignalEvent) error { return nil }, &wsfed.ReceiverOptions{
		PollIntervalMs: 60000, Pep: party.EmbeddedPEP(), Log: &memLog{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := receiver.Start(); err != nil {
		t.Fatal(err)
	}
	receiver.Stop()
	stub.mu.Lock()
	if len(stub.patches) != 1 || !containsAnyText(asList(stub.patches[0]["events_requested"]), pep.PoliciesChangedEvent) {
		t.Fatal(stub.patches)
	}
	stub.patches = nil
	stub.patchStatus = 404
	stub.streams = []map[string]any{{
		"stream_id": "old", "iss": stub.server.URL, "aud": "my-app",
		"delivery":         map[string]any{"method": "urn:ietf:rfc:8936", "endpoint_url": stub.server.URL + "/ssf/poll/old"},
		"events_requested": []any{"https://schemas.openid.net/secevent/caep/event-type/session-revoked"},
		"events_delivered": []any{"https://schemas.openid.net/secevent/caep/event-type/session-revoked"},
	}}
	stub.mu.Unlock()
	again, err := wsfed.NewSignalsReceiver(stub.server.URL, func([]string, *wsfed.SignalEvent) error { return nil }, &wsfed.ReceiverOptions{
		PollIntervalMs: 60000, Pep: party.EmbeddedPEP(), Log: &memLog{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer again.Stop()
	if err := again.Start(); err != nil {
		t.Fatal(err)
	}
}

func TestThePolicyEventReachesThePepAndTheStreamStateFollowsThePoll(t *testing.T) {
	stub := newTx(t)
	party := quietParty(t, "local", nil)
	receiver, err := wsfed.NewSignalsReceiver(stub.server.URL, func([]string, *wsfed.SignalEvent) error { return nil }, &wsfed.ReceiverOptions{
		PollIntervalMs: 60000, Pep: party.EmbeddedPEP(), Log: &memLog{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Stop()
	if err := receiver.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if party.Pep().Status().EventStream.AsString() != "requested" {
		t.Fatal(party.Pep().Status().EventStream)
	}
	before := party.Pep().Status().EventsReceived
	stub.put("j-other", pep.PoliciesChangedEvent, map[string]any{"pep": "someone-else"})
	if _, err := receiver.PollOnce(); err != nil {
		t.Fatal(err)
	}
	if party.Pep().Status().EventsReceived != before {
		t.Fatal(party.Pep().Status().EventsReceived)
	}
	stub.put("j-ours", pep.PoliciesChangedEvent, map[string]any{"pep": "pep-demo"})
	if _, err := receiver.PollOnce(); err != nil {
		t.Fatal(err)
	}
	if party.Pep().Status().EventsReceived != before+1 {
		t.Fatal(party.Pep().Status().EventsReceived, before)
	}
	stub.mu.Lock()
	stub.pollStatus = 500
	stub.mu.Unlock()
	_, _ = receiver.PollOnce()
	if party.Pep().Status().EventStream.AsString() != "down" {
		t.Fatal(party.Pep().Status().EventStream)
	}
	stub.mu.Lock()
	stub.pollStatus = 0
	stub.mu.Unlock()
	if _, err := receiver.PollOnce(); err != nil {
		t.Fatal(err)
	}
	if party.Pep().Status().EventStream.AsString() != "requested" {
		t.Fatal(party.Pep().Status().EventStream)
	}
}

func TestCentralWithoutAPermitCacheDoesNotAskForThePolicyEvent(t *testing.T) {
	party := quietParty(t, "central", nil)
	receiver, err := wsfed.NewSignalsReceiver("http://127.0.0.1:9", func([]string, *wsfed.SignalEvent) error { return nil }, &wsfed.ReceiverOptions{
		Pep: party.EmbeddedPEP(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if containsString(receiver.EventsRequested(), pep.PoliciesChangedEvent) {
		t.Fatal(receiver.EventsRequested())
	}
}

func containsString(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

func containsAnyText(list []any, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

func asList(value any) []any {
	list, _ := value.([]any)
	return list
}
