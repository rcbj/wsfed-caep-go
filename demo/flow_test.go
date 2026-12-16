// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//go:build iyapep

package demo

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rcbj/wsfed-caep-go/stubidp"
	"github.com/rcbj/wsfed-caep-go/wsfed"
)

// TestDemoFlowMatchesThePolicy walks the demo the way the browser check does.
// A signed-in page has the three tabs. Asking for a verification event is
// reported only when a log row carries the event, and the three protected
// calls move the PEP from 0 to 3 decisions (2 allowed, 1 refused). The other
// user, whose directory attribute attr1 is not abc123, is refused the
// attribute page. Reading an order stays permitted: that rule needs an acr,
// which both sign-ins have. Writing an order is refused for both.
//
// attr1 is not a claim. The local PEP asks the PDP's PIP, which answers from
// the name claim. acr is the assertion's authentication context. DecideSession
// refuses a sign-in the receiver is not tracking, so each cookie session is
// tracked before a protected call.
func TestDemoFlowMatchesThePolicy(t *testing.T) {
	pdp := startOrdersPDP(t, "pep-wsfed-go", "wsfed-caep-go-demo-user")
	rp, err := wsfed.Create(map[string]any{
		"realm":       stubidp.Realm,
		"replyUrl":    stubidp.Reply,
		"privateKey":  stubidp.RPKey,
		"certificate": stubidp.RPCert,
		"idpMetadata": stubidp.IdPMetadata(nil),
		"pep": map[string]any{
			"name":                "pep-wsfed-go",
			"mode":                "local",
			"assertionKey":        writePepKey(t),
			"pdpUrl":              pdp.url,
			"timeoutMs":           500,
			"heartbeatIntervalMs": 60000,
		},
	}, t.TempDir())
	if err != nil {
		t.Fatalf("relying party: %v", err)
	}
	t.Cleanup(rp.Stop)
	status := rp.Pep().Status()
	if !status.HoldsPolicy || status.PolicyCount != 1 || status.Name != "pep-wsfed-go" || status.LastError != "" {
		t.Fatalf("pep did not hold the orders policy: holds %v count %d name %s error %s", status.HoldsPolicy, status.PolicyCount, status.Name, status.LastError)
	}

	app := New(rp, nil)
	tx := startVerificationTransmitter(t, "wsfed-caep-demo", wsfed.Event["verification"])
	off := false
	receiver, err := wsfed.NewSignalsReceiver(tx.url, func([]string, *wsfed.SignalEvent) error { return nil }, &wsfed.ReceiverOptions{
		Headers:        func() map[string]string { return map[string]string{"authorization": "Bearer app-token"} },
		PollIntervalMs: 50,
		AddSubjects:    &off,
		Log:            quietLog{},
	})
	if err != nil {
		t.Fatal(err)
	}
	receiver.On("*", func(event *wsfed.SignalEvent) error {
		app.Remember(event)
		return nil
	})
	if err := receiver.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(receiver.Stop)
	app.Receiver = receiver

	for _, user := range []string{"wsfed-caep-go-demo-user", "wsfed-demo-denied"} {
		acr := "mfa"
		login := &wsfed.Login{
			NameID:               "urn:uuid:" + user,
			Issuer:               "https://localhost:8081",
			AuthnInstant:         time.Now(),
			AuthnContextClassRef: &acr,
			Attributes: map[string][]string{
				wsfed.NameClaim: {user},
				"username":      {user},
			},
		}
		expires := app.addSession(user, login)
		receiver.Track(user, login, &expires)
	}

	for _, path := range []string{"/attribute-protected", "/orders/42"} {
		status, body, _ := demoCall(app, http.MethodGet, path, "")
		if status != http.StatusUnauthorized || !strings.Contains(body, "<h1>Sign in</h1>") || !strings.Contains(body, "Sign in to continue.") {
			t.Fatalf("signed out %s: %d %s", path, status, body)
		}
	}

	homeStatus, home, _ := demoCall(app, http.MethodGet, "/", "wsfed-caep-go-demo-user")
	requireText(t, homeStatus, http.StatusOK, home, []string{
		"<h1>Signed in as wsfed-caep-go-demo-user</h1>",
		"Signed in as <strong>wsfed-caep-go-demo-user</strong> by https://localhost:8081.",
		`role="tablist"`,
		`role="tab"`,
		">Identity<",
		">CAEP &amp; RISC events<",
		">Policy enforcement<",
	})
	eventsStatus, events, _ := demoCall(app, http.MethodGet, "/?tab=events", "wsfed-caep-go-demo-user")
	requireText(t, eventsStatus, http.StatusOK, events, []string{"Ask for a verification event", "No CAEP or RISC event yet."})
	if strings.Contains(events, `class="log-item"`) {
		t.Fatalf("an event row before the request: %s", events)
	}
	_, pepPage, _ := demoCall(app, http.MethodGet, "/?tab=pep", "wsfed-caep-go-demo-user")
	requireCounts(t, pepPage, "pep-wsfed-go", 0, 0, 0)

	asked, _, fields := demoCall(app, http.MethodPost, "/signals/verify", "wsfed-caep-go-demo-user")
	if asked != http.StatusSeeOther || !strings.Contains(fields.Get("Location"), "verify=sent") {
		t.Fatalf("verify: %d %s", asked, fields.Get("Location"))
	}
	reportedStatus, reported, _ := demoCall(app, http.MethodGet, "/?tab=events", "wsfed-caep-go-demo-user")
	if reportedStatus != http.StatusOK || strings.Count(reported, `class="log-item"`) != 1 || !strings.Contains(reported, wsfed.Event["verification"]) {
		t.Fatalf("the verification event was not reported as a log row: %d %s", reportedStatus, reported)
	}

	attrStatus, attribute, _ := demoCall(app, http.MethodGet, "/attribute-protected", "wsfed-caep-go-demo-user")
	requireText(t, attrStatus, http.StatusOK, attribute, []string{"<h1>Allowed</h1>", "your <code>attr1</code> is <code>abc123</code>"})
	orderStatus, order, _ := demoCall(app, http.MethodGet, "/orders/42", "wsfed-caep-go-demo-user")
	requireText(t, orderStatus, http.StatusOK, order, []string{"<h1>Order 42</h1>", "The PEP permitted <code>read</code>."})
	writeStatus, write, _ := demoCall(app, http.MethodPost, "/orders/42", "wsfed-caep-go-demo-user")
	requireText(t, writeStatus, http.StatusForbidden, write, []string{"<h1>Not allowed</h1>", "The PEP denied <code>write</code> on order 42"})
	_, pepAfter, _ := demoCall(app, http.MethodGet, "/?tab=pep", "wsfed-caep-go-demo-user")
	requireCounts(t, pepAfter, "pep-wsfed-go", 3, 2, 1)
	liveStatus, live, _ := demoCall(app, http.MethodGet, "/live-status", "wsfed-caep-go-demo-user")
	requireLiveCounts(t, liveStatus, live, 3, 2, 1)

	deniedStatus, deniedHome, _ := demoCall(app, http.MethodGet, "/", "wsfed-demo-denied")
	requireText(t, deniedStatus, http.StatusOK, deniedHome, []string{"<h1>Signed in as wsfed-demo-denied</h1>", ">Policy enforcement<"})
	_, still, _ := demoCall(app, http.MethodGet, "/?tab=pep", "wsfed-demo-denied")
	requireCounts(t, still, "pep-wsfed-go", 3, 2, 1)
	deniedAttrStatus, deniedAttribute, _ := demoCall(app, http.MethodGet, "/attribute-protected", "wsfed-demo-denied")
	requireText(t, deniedAttrStatus, http.StatusForbidden, deniedAttribute, []string{"<h1>Not allowed</h1>"})
	deniedOrderStatus, deniedOrder, _ := demoCall(app, http.MethodGet, "/orders/42", "wsfed-demo-denied")
	requireText(t, deniedOrderStatus, http.StatusOK, deniedOrder, []string{"<h1>Order 42</h1>", "The PEP permitted <code>read</code>."})
	deniedWriteStatus, deniedWrite, _ := demoCall(app, http.MethodPost, "/orders/42", "wsfed-demo-denied")
	requireText(t, deniedWriteStatus, http.StatusForbidden, deniedWrite, []string{"<h1>Not allowed</h1>", "The PEP denied <code>write</code> on order 42"})
	finalStatus, finalLive, _ := demoCall(app, http.MethodGet, "/live-status", "wsfed-demo-denied")
	requireLiveCounts(t, finalStatus, finalLive, 6, 3, 3)
}

func requireText(t *testing.T, status, want int, body string, parts []string) {
	t.Helper()
	if status != want {
		t.Fatalf("status %d, want %d: %s", status, want, body)
	}
	for _, part := range parts {
		if !strings.Contains(body, part) {
			t.Fatalf("missing %q in %s", part, body)
		}
	}
}

func requireCounts(t *testing.T, body, name string, decisions, allowed, refused int) {
	t.Helper()
	for _, part := range []string{
		"<th>Decisions</th><td>" + fmt.Sprint(decisions) + "</td>",
		"<th>Allowed</th><td>" + fmt.Sprint(allowed) + "</td>",
		"<th>Denied</th><td>" + fmt.Sprint(refused) + "</td>",
		"<th>Policies held</th><td>1</td>",
		"<th>Name</th><td>" + name + "</td>",
		`id="pep-decisions"`,
		`id="pep-cached-policy"`,
		`id="pep-the-pep"`,
		`id="pep-control-plane"`,
	} {
		if !strings.Contains(body, part) {
			t.Fatalf("missing %q in %s", part, body)
		}
	}
}

func requireLiveCounts(t *testing.T, status int, body string, decisions, allowed, refused int) {
	t.Helper()
	if status != http.StatusOK {
		t.Fatalf("live-status %d %s", status, body)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		t.Fatalf("live-status: %v %s", err, body)
	}
	pep, _ := doc["pep"].(map[string]any)
	if pep == nil || int(numberOf(pep["decisions"])) != decisions || int(numberOf(pep["allowed"])) != allowed || int(numberOf(pep["refused"])) != refused {
		t.Fatalf("live-status counts: %s", body)
	}
}

func numberOf(value any) float64 {
	switch n := value.(type) {
	case float64:
		return n
	case json.Number:
		f, _ := n.Float64()
		return f
	default:
		return 0
	}
}

func demoCall(app *App, method, target, sid string) (int, string, http.Header) {
	headers := map[string]string{}
	if sid != "" {
		headers["cookie"] = "wsfed_caep_go_sid=" + sign(app.secret, sid)
	}
	status, fields, payload := app.Handle(method, target, headers, nil)
	out := http.Header{}
	for _, field := range fields {
		out.Add(field.Name, field.Value)
	}
	return status, string(payload), out
}

type quietLog struct{}

func (quietLog) Info(string)  {}
func (quietLog) Warn(string)  {}
func (quietLog) Error(string) {}

func writePepKey(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "pep-key.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

type ordersPDP struct {
	url     string
	name    string
	allowed string
	server  *httptest.Server
	mu      sync.Mutex
	seen    []string
}

func startOrdersPDP(t *testing.T, name, allowed string) *ordersPDP {
	t.Helper()
	pdp := &ordersPDP{name: name, allowed: allowed}
	pdp.server = httptest.NewServer(http.HandlerFunc(pdp.serve))
	pdp.url = pdp.server.URL
	t.Cleanup(pdp.server.Close)
	return pdp
}

func (p *ordersPDP) serve(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	p.mu.Lock()
	p.seen = append(p.seen, r.Method+" "+r.URL.Path)
	p.mu.Unlock()
	if r.Method == http.MethodPost && r.URL.Path == "/oauth2/token" {
		writeJSON(w, 200, map[string]any{"access_token": "tok-xacml:pep", "token_type": "DPoP", "expires_in": 300})
		return
	}
	if !strings.HasPrefix(r.Header.Get("Authorization"), "DPoP ") || r.Header.Get("DPoP") == "" {
		writeJSON(w, 401, map[string]any{"error": "invalid_token"})
		return
	}
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/xacml/pep/register":
		writeJSON(w, 201, map[string]any{"registered": true, "name": p.name, "created": true})
	case r.Method == http.MethodPost && r.URL.Path == "/xacml/pep/heartbeat":
		writeJSON(w, 200, map[string]any{"acknowledged": true, "name": p.name, "syncToken": "p1", "current": true, "action": ""})
	case r.Method == http.MethodGet && r.URL.Path == "/xacml/pep/policies":
		if r.Header.Get("If-None-Match") == `"p1"` {
			w.Header().Set("ETag", `"p1"`)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"p1"`)
		writeJSON(w, 200, map[string]any{
			"syncToken": "p1", "root": "orders", "policies": []any{ordersPolicyDocument()}, "withheld": []any{}, "note": "",
		})
	case r.Method == http.MethodGet && r.URL.Path == "/xacml/pep/authzen-catalogue":
		if r.Header.Get("If-None-Match") == `"c1"` {
			w.Header().Set("ETag", `"c1"`)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"c1"`)
		writeJSON(w, 200, map[string]any{
			"syncToken": "c1", "realm": "demo", "apiObject": nil,
			"rows":    []any{map[string]any{"object": "subject", "property": "acr", "attributeId": "urn:example:acr"}},
			"leftOut": 0,
			"settings": map[string]any{
				"enabled": true, "resolveSubjectTypes": []any{"user"}, "batchEnabled": true,
				"maxEvaluations": 100, "maxBodyBytes": 65536, "returnReasons": false,
				"obligationsProfile": false, "tokenExchange": false,
				"tokenExchangeDetailTypes": []any{}, "tokenExchangeTokenTypes": []any{},
			},
			"note": "",
		})
	case r.Method == http.MethodPost && r.URL.Path == "/xacml/pip":
		value := "not-abc123"
		if strings.Contains(string(raw), ">"+p.allowed+"<") {
			value = "abc123"
		}
		w.Header().Set("Content-Type", "application/xml")
		_, _ = io.WriteString(w, pipAttr1(value))
	case r.Method == http.MethodPost && r.URL.Path == "/admin-api/pep-audit":
		writeJSON(w, 200, map[string]any{"acknowledged": 1, "recorded": 1, "duplicates": 0, "ignored": 0, "recording": true})
	default:
		writeJSON(w, 404, map[string]any{"error": "not_found", "path": r.URL.Path})
	}
}

func ordersPolicyDocument() map[string]any {
	const (
		ns       = `xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17"`
		xs       = "http://www.w3.org/2001/XMLSchema#string"
		action   = "urn:oasis:names:tc:xacml:3.0:attribute-category:action"
		resource = "urn:oasis:names:tc:xacml:3.0:attribute-category:resource"
		subject  = "urn:oasis:names:tc:xacml:1.0:subject-category:access-subject"
		match    = "urn:oasis:names:tc:xacml:1.0:function:string-equal"
	)
	equals := func(category, id, value string) string {
		return `<Match MatchId="` + match + `"><AttributeValue DataType="` + xs + `">` + value + `</AttributeValue><AttributeDesignator Category="` + category + `" AttributeId="` + id + `" DataType="` + xs + `" MustBePresent="false"/></Match>`
	}
	readOrder := `<Rule RuleId="readOrder" Effect="Permit"><Target><AnyOf><AllOf>` +
		equals(action, "urn:oasis:names:tc:xacml:1.0:action:action-id", "read") +
		equals(resource, "urn:sts:xacml:authzen:resource-type", "order") +
		`</AllOf></AnyOf></Target><Condition><Apply FunctionId="urn:oasis:names:tc:xacml:1.0:function:integer-greater-than"><Apply FunctionId="urn:oasis:names:tc:xacml:1.0:function:string-bag-size"><AttributeDesignator Category="` + subject + `" AttributeId="urn:example:acr" DataType="` + xs + `" MustBePresent="false"/></Apply><AttributeValue DataType="http://www.w3.org/2001/XMLSchema#integer">0</AttributeValue></Apply></Condition></Rule>`
	readAttr := `<Rule RuleId="readAttributeProtected" Effect="Permit"><Target><AnyOf><AllOf>` +
		equals(action, "urn:oasis:names:tc:xacml:1.0:action:action-id", "read") +
		equals(resource, "urn:sts:xacml:authzen:resource-type", "attribute-protected") +
		`</AllOf></AnyOf></Target><Condition><Apply FunctionId="urn:oasis:names:tc:xacml:1.0:function:string-is-in"><AttributeValue DataType="` + xs + `">abc123</AttributeValue><AttributeDesignator Category="` + subject + `" AttributeId="urn:sts:xacml:attribute:attr1" DataType="` + xs + `" MustBePresent="false"/></Apply></Condition></Rule>`
	document := `<Policy ` + ns + ` PolicyId="urn:example:pepdemo-orders" Version="1.0" RuleCombiningAlgId="urn:oasis:names:tc:xacml:1.0:rule-combining-algorithm:first-applicable"><Target/>` +
		readOrder + readAttr + `<Rule RuleId="otherwise" Effect="Deny"/></Policy>`
	return map[string]any{
		"name": "orders", "policyId": "urn:example:pepdemo-orders", "kind": "Policy", "version": "1.0",
		"combiningAlgId": "urn:oasis:names:tc:xacml:1.0:rule-combining-algorithm:first-applicable",
		"isRoot":         true, "description": "", "document": document,
	}
}

func pipAttr1(value string) string {
	return `<?xml version="1.0" encoding="UTF-8"?>` +
		`<PIPResponse xmlns="urn:sts:xacml:pip:1.0"><Attributes xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" Category="urn:oasis:names:tc:xacml:1.0:subject-category:access-subject">` +
		`<Attribute AttributeId="urn:sts:xacml:attribute:attr1" IncludeInResult="false"><AttributeValue DataType="http://www.w3.org/2001/XMLSchema#string">` + value + `</AttributeValue></Attribute>` +
		`</Attributes></PIPResponse>`
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	payload, _ := json.Marshal(value)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(payload)
}

type verificationTransmitter struct {
	url       string
	aud       string
	eventType string
	server    *httptest.Server
	key       *rsa.PrivateKey
	jwk       map[string]any
	mu        sync.Mutex
	queue     map[string]string
	order     []string
}

func startVerificationTransmitter(t *testing.T, aud, eventType string) *verificationTransmitter {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tx := &verificationTransmitter{
		aud: aud, eventType: eventType, key: key,
		jwk: rsaPublicJWK(&key.PublicKey, "k1"), queue: map[string]string{},
	}
	tx.server = httptest.NewServer(http.HandlerFunc(tx.serve))
	tx.url = tx.server.URL
	t.Cleanup(tx.server.Close)
	return tx
}

func (tx *verificationTransmitter) serve(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	open := r.URL.Path == "/.well-known/ssf-configuration" || r.URL.Path == "/jwks"
	if !open && r.Header.Get("Authorization") != "Bearer app-token" {
		writeJSON(w, 401, map[string]any{"error": "invalid_token"})
		return
	}
	switch {
	case r.URL.Path == "/.well-known/ssf-configuration":
		writeJSON(w, 200, map[string]any{
			"issuer": tx.url, "jwks_uri": tx.url + "/jwks",
			"configuration_endpoint": tx.url + "/ssf/stream", "verification_endpoint": tx.url + "/ssf/verify",
			"delivery_methods_supported": []string{"urn:ietf:rfc:8936"},
		})
	case r.URL.Path == "/jwks":
		writeJSON(w, 200, map[string]any{"keys": []any{tx.jwk}})
	case r.URL.Path == "/ssf/stream" && r.Method == http.MethodGet:
		writeJSON(w, 200, []any{})
	case r.URL.Path == "/ssf/stream" && r.Method == http.MethodPost:
		var doc map[string]any
		_ = json.Unmarshal(raw, &doc)
		delivery, _ := doc["delivery"].(map[string]any)
		method, _ := delivery["method"].(string)
		writeJSON(w, 201, map[string]any{
			"stream_id": "ssf-demo", "iss": tx.url, "aud": tx.aud,
			"delivery":         map[string]any{"method": method, "endpoint_url": tx.url + "/ssf/poll/ssf-demo"},
			"events_requested": doc["events_requested"], "events_delivered": doc["events_requested"],
		})
	case r.URL.Path == "/ssf/verify" && r.Method == http.MethodPost:
		var doc map[string]any
		_ = json.Unmarshal(raw, &doc)
		state, _ := doc["state"].(string)
		tx.enqueue(state)
		w.WriteHeader(http.StatusNoContent)
	case strings.HasPrefix(r.URL.Path, "/ssf/poll/"):
		var doc struct {
			Ack []string `json:"ack"`
		}
		_ = json.Unmarshal(raw, &doc)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(tx.poll(doc.Ack))
	default:
		writeJSON(w, 404, map[string]any{"error": "not_found"})
	}
}

func (tx *verificationTransmitter) enqueue(state string) {
	buf := make([]byte, 16)
	_, _ = rand.Read(buf)
	jti := fmt.Sprintf("%x", buf)
	payload := map[string]any{
		"iss": tx.url, "aud": tx.aud, "jti": jti, "iat": time.Now().Unix(),
		"events": map[string]any{tx.eventType: map[string]any{"state": state}},
	}
	token := signSET(payload, tx.key)
	tx.mu.Lock()
	tx.queue[jti] = token
	tx.order = append(tx.order, jti)
	tx.mu.Unlock()
}

func (tx *verificationTransmitter) poll(ack []string) []byte {
	tx.mu.Lock()
	defer tx.mu.Unlock()
	for _, jti := range ack {
		delete(tx.queue, jti)
	}
	var b strings.Builder
	b.WriteString(`{"sets":{`)
	first := true
	for _, jti := range tx.order {
		token, ok := tx.queue[jti]
		if !ok {
			continue
		}
		if !first {
			b.WriteByte(',')
		}
		first = false
		jb, _ := json.Marshal(jti)
		tb, _ := json.Marshal(token)
		b.Write(jb)
		b.WriteByte(':')
		b.Write(tb)
	}
	b.WriteString(`},"moreAvailable":false}`)
	return []byte(b.String())
}

func signSET(payload map[string]any, key *rsa.PrivateKey) string {
	header := map[string]any{"alg": "RS256", "kid": "k1", "typ": "secevent+jwt"}
	hb, _ := json.Marshal(header)
	pb, _ := json.Marshal(payload)
	h := base64.RawURLEncoding.EncodeToString(hb)
	p := base64.RawURLEncoding.EncodeToString(pb)
	sum := sha256.Sum256([]byte(h + "." + p))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		panic(err)
	}
	return h + "." + p + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func rsaPublicJWK(key *rsa.PublicKey, kid string) map[string]any {
	return map[string]any{
		"kty": "RSA", "n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		"kid": kid, "alg": "RS256", "use": "sig",
	}
}
