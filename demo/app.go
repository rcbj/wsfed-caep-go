// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// Package demo is the WS-Federation example application.
package demo

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rcbj/wsfed-caep-go/wsfed"
)

//go:embed public/styles.css
var stylesCSS []byte

var gifBytes []byte

func init() {
	gifBytes, _ = base64.StdEncoding.DecodeString("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7")
}

// App is the request handler the example and the tests share. GET /live-status is JSON:
// signedIn, subject, receiver, and the accepted Shared Signals events (type and jti). It never
// includes tokens or assertions.
type App struct {
	RP *wsfed.RelyingParty
	// Receiver is set before the App serves its first request; read it
	// through receiver().
	Receiver      *wsfed.SignalsReceiver
	mu            sync.Mutex
	sessions      map[string]*demoSession
	events        [][2]string
	receiverState string
	secret        []byte
	replyPath     string
	secure        string
}

// SessionLifetime is how long a demo sign-in lasts, as in the other demos;
// a sign-in whose assertion names an earlier session end ends then.
const SessionLifetime = 8 * time.Hour

// demoSession is one local sign-in and when it ends.
type demoSession struct {
	login   *wsfed.Login
	expires time.Time
}

func New(rp *wsfed.RelyingParty, receiver *wsfed.SignalsReceiver) *App {
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	reply, _ := url.Parse(rp.Config.ReplyURL)
	path := "/wsfed"
	if reply != nil && reply.Path != "" {
		path = reply.Path
	}
	secure := ""
	if reply != nil && reply.Scheme == "https" {
		secure = "; Secure"
	}
	return &App{RP: rp, Receiver: receiver, sessions: map[string]*demoSession{}, receiverState: "not configured", secret: secret, replyPath: path, secure: secure}
}

func sign(secret []byte, value string) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(value))
	encoded := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return value + "." + encoded
}

func unsign(secret []byte, signed string) string {
	if signed == "" || !strings.Contains(signed, ".") {
		return ""
	}
	value := signed[:strings.LastIndex(signed, ".")]
	if hmac.Equal([]byte(sign(secret, value)), []byte(signed)) {
		return value
	}
	return ""
}

func cookies(header string) map[string]string {
	out := map[string]string{}
	for _, part := range strings.Split(header, ";") {
		if !strings.Contains(part, "=") {
			continue
		}
		name, value, _ := strings.Cut(strings.TrimSpace(part), "=")
		if name != "" && value != "" {
			if _, ok := out[name]; !ok {
				out[name] = value
			}
		}
	}
	return out
}

func esc(value string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(value)
}

type header struct {
	Name  string
	Value string
}

// Drop forgets a local session, for example when a signal ends it.
func (a *App) Drop(id string) {
	a.mu.Lock()
	delete(a.sessions, id)
	a.mu.Unlock()
}

// session is a live sign-in, or nil. An expired one is dropped here.
func (a *App) session(id string) *wsfed.Login {
	if id == "" {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	held := a.sessions[id]
	if held == nil {
		return nil
	}
	if !time.Now().Before(held.expires) {
		delete(a.sessions, id)
		return nil
	}
	return held.login
}

// addSession keeps a new sign-in and sweeps the expired ones, so the map
// holds only sign-ins that are still live and cannot grow without bound.
func (a *App) addSession(id string, login *wsfed.Login) time.Time {
	now := time.Now()
	expires := now.Add(SessionLifetime)
	if login != nil && login.SessionNotOnOrAfter != nil && login.SessionNotOnOrAfter.Before(expires) {
		expires = *login.SessionNotOnOrAfter
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for other, held := range a.sessions {
		if !now.Before(held.expires) {
			delete(a.sessions, other)
		}
	}
	a.sessions[id] = &demoSession{login: login, expires: expires}
	return expires
}

func (a *App) receiver() *wsfed.SignalsReceiver {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.Receiver
}

// sessionIsSubject reports whether an event's subject names the person
// signed in: their person attribute, or their email address.
func sessionIsSubject(login *wsfed.Login, subject map[string]string) bool {
	if login == nil {
		return false
	}
	tracked := wsfed.TrackedFrom("", login, "", nil)
	if person := subject["person"]; person != "" && person == tracked.Person {
		return true
	}
	email := strings.ToLower(subject["email"])
	return email != "" && email == strings.ToLower(tracked.Email)
}

// SetReceiverState is what GET /live-status reports as receiver.
func (a *App) SetReceiverState(state string) {
	a.mu.Lock()
	a.receiverState = state
	a.mu.Unlock()
}

// Remember records an accepted Shared Signals event for GET /live-status.
func (a *App) Remember(event *wsfed.SignalEvent) {
	a.mu.Lock()
	a.events = append(a.events, [2]string{event.Type, event.JTI})
	// iya-sts main sets the WS-Federation assertion's SessionIndex to the
	// assertion id. The CAEP session-revoked subject names the sign-on
	// session instead, so the index finds nobody and the end callback is not
	// asked to drop this login. This demo then ends the sessions of the
	// person the event names, and nobody else's; every signed-in user still
	// sees every event on /live-status.
	var ids []string
	if event.Type == wsfed.Event["session_revoked"] && len(event.Sessions) == 0 {
		for id, held := range a.sessions {
			if sessionIsSubject(held.login, event.Subject) {
				ids = append(ids, id)
				delete(a.sessions, id)
			}
		}
	}
	receiver := a.Receiver
	a.mu.Unlock()
	if receiver != nil {
		for _, id := range ids {
			receiver.Untrack(id)
		}
	}
}

func (a *App) liveStatus(sid string) (int, []header, []byte) {
	who := a.session(sid)
	a.mu.Lock()
	events := make([]map[string]string, 0, len(a.events))
	for _, item := range a.events {
		events = append(events, map[string]string{"type": item[0], "jti": item[1]})
	}
	state := a.receiverState
	a.mu.Unlock()
	var subject any
	if who != nil {
		if name := displayName(who); name != "" {
			subject = name
		}
	}
	status := map[string]any{
		"signedIn": who != nil,
		"subject":  subject,
		"receiver": state,
		"events":   events,
	}
	if mapped := a.RP.PepStatus(); mapped != nil {
		status["pep"] = mapped
	}
	body, _ := json.Marshal(status)
	return 200, []header{{"content-type", "application/json"}, {"cache-control", "no-store"}}, body
}

// Stop ends the receiver and the embedded PEP. Safe when either was never started.
func (a *App) Stop() {
	if a == nil {
		return
	}
	a.mu.Lock()
	receiver := a.Receiver
	party := a.RP
	a.mu.Unlock()
	if receiver != nil {
		receiver.Stop()
	}
	if party != nil {
		party.Stop()
	}
}

func (a *App) pending(value string, age int) string {
	secure := a.secure
	if secure == "" {
		secure = "; Secure"
	}
	return fmt.Sprintf("wsfed_caep_go_pending=%s; Path=%s; HttpOnly; SameSite=None%s; Max-Age=%d", value, a.replyPath, secure, age)
}

// Handle one request. Headers are lower-case names.
func (a *App) Handle(method, target string, headers map[string]string, body []byte) (int, []header, []byte) {
	parsed, _ := url.Parse(target)
	path := "/"
	if parsed != nil && parsed.Path != "" {
		path = parsed.Path
	}
	jar := cookies(headers["cookie"])
	sid := unsign(a.secret, jar["wsfed_caep_go_sid"])
	method = strings.ToUpper(method)
	if path == "/healthz" && method == "GET" {
		return 200, []header{{"content-type", "text/plain"}}, []byte("ok")
	}
	if path == "/live-status" && method == "GET" {
		return a.liveStatus(sid)
	}
	if path == "/login" && method == "GET" {
		request, err := a.RP.Login(&wsfed.LoginOptions{RelayState: strPtr("/")})
		if err != nil {
			return 500, []header{{"content-type", "text/plain"}}, []byte(err.Error())
		}
		return 302, []header{{"location", request.URL}, {"set-cookie", a.pending(sign(a.secret, request.ID), 600)}}, nil
	}
	if path == a.replyPath && a.RP.IsSignOutCleanup(wsfed.ReplyRequest{Method: method, URL: target}) {
		if sid != "" {
			a.Drop(sid)
			if receiver := a.receiver(); receiver != nil {
				receiver.Untrack(sid)
			}
		}
		return 200, []header{{"content-type", "image/gif"}, {"set-cookie", "wsfed_caep_go_sid=; Path=/; HttpOnly; Max-Age=0" + a.secure}}, gifBytes
	}
	if path == a.replyPath && method == "POST" {
		pending := unsign(a.secret, jar["wsfed_caep_go_pending"])
		var ids []string
		if pending != "" {
			ids = []string{pending}
		}
		who, err := a.RP.HandleReply(wsfed.ReplyRequest{Method: "POST", URL: target, Body: string(body)}, ids)
		if err != nil {
			return 400, []header{{"content-type", "text/plain"}}, []byte("Sign-in failed.")
		}
		sessionID := tokenURL(24)
		expires := a.addSession(sessionID, who)
		if receiver := a.receiver(); receiver != nil {
			receiver.Track(sessionID, who, &expires)
		}
		next := "/"
		if who.RelayState != nil && strings.HasPrefix(*who.RelayState, "/") && !strings.HasPrefix(*who.RelayState, "//") {
			next = *who.RelayState
		}
		return 303, []header{
			{"location", next},
			{"set-cookie", a.pending("", 0)},
			{"set-cookie", fmt.Sprintf("wsfed_caep_go_sid=%s; Path=/; HttpOnly; SameSite=Lax%s; Max-Age=%d", sign(a.secret, sessionID), a.secure, int(time.Until(expires).Seconds()))},
		}, nil
	}
	if path == "/logout" && method == "POST" {
		if sid != "" {
			a.Drop(sid)
			if receiver := a.receiver(); receiver != nil {
				receiver.Untrack(sid)
			}
		}
		replyURL, _ := url.Parse(a.RP.Config.ReplyURL)
		origin := "/"
		if replyURL != nil {
			origin = replyURL.Scheme + "://" + replyURL.Host + "/"
		}
		location, err := a.RP.Logout(origin)
		if err != nil {
			return 500, []header{{"content-type", "text/plain"}}, []byte(err.Error())
		}
		return 303, []header{{"location", location}, {"set-cookie", "wsfed_caep_go_sid=; Path=/; HttpOnly; Max-Age=0" + a.secure}}, nil
	}
	if path == "/FederationMetadata/2007-06/FederationMetadata.xml" && method == "GET" {
		return 200, []header{{"content-type", "application/samlmetadata+xml"}}, []byte(a.RP.Metadata())
	}
	if path == "/attribute-protected" {
		return a.enforce(sid, "read", "attribute-protected", "attr1")
	}
	if strings.HasPrefix(path, "/orders/") {
		orderID := strings.TrimPrefix(path, "/orders/")
		if orderID != "" && !strings.Contains(orderID, "/") {
			action := "write"
			if method == "GET" {
				action = "read"
			}
			return a.enforce(sid, action, "order", orderID)
		}
	}
	if path == "/pep-status" && method == "GET" {
		return a.pepStatus()
	}
	if path == "/signals/verify" && method == "POST" {
		return a.verify(sid)
	}
	if path == "/" && method == "GET" {
		who := a.session(sid)
		if who == nil {
			page := `<p><a href="/login">Sign in with WS-Federation</a></p>`
			return 200, []header{{"content-type", "text/html; charset=utf-8"}}, []byte(shell(page, who))
		}
		tab := "identity"
		notice := ""
		if parsed != nil {
			if asked := parsed.Query().Get("tab"); asked == "events" || asked == "pep" {
				tab = asked
			}
			notice = parsed.Query().Get("verify")
		}
		identity := "<p>Signed in as <strong>" + esc(displayName(who)) + "</strong> by " + esc(who.Issuer) + ".</p>" +
			`<form method="post" action="/logout"><button>Sign out</button></form>`
		content := identity
		if tab == "events" {
			content = a.eventsPanel(notice)
		} else if tab == "pep" {
			content = a.policyPanel()
		}
		page := "<h1>Signed in as " + esc(displayName(who)) + "</h1>" + sectionTabs(tab) + `<div role="tabpanel" id="panel">` + content + `</div>`
		return 200, []header{{"content-type", "text/html; charset=utf-8"}, {"cache-control", "no-store"}}, []byte(shell(page, who))
	}
	if path == "/styles.css" && method == "GET" {
		body := stylesCSS
		if len(body) == 0 {
			body = []byte("body{font-family:sans-serif}\n")
		}
		return 200, []header{{"content-type", "text/css"}}, body
	}
	return 404, []header{{"content-type", "text/plain"}}, []byte("Not found")
}

func (a *App) pepStatus() (int, []header, []byte) {
	mapped := a.RP.PepStatus()
	var payload any = map[string]any{"configured": false}
	if mapped != nil {
		payload = mapped
	}
	raw, _ := json.Marshal(payload)
	return 200, []header{{"content-type", "application/json"}, {"cache-control", "no-store"}}, raw
}

func sectionTabs(active string) string {
	return `<nav class="page-tabs" role="tablist" aria-label="Sections">` +
		tabLink("identity", "Identity", active) +
		tabLink("events", "CAEP &amp; RISC events", active) +
		tabLink("pep", "Policy enforcement", active) +
		`</nav>`
}

func tabLink(id, label, active string) string {
	selected := "false"
	current := ""
	if id == active {
		selected = "true"
		current = ` aria-current="page"`
	}
	return `<a class="page-tab" role="tab" href="/?tab=` + id + `" aria-selected="` + selected + `"` + current + `>` + label + `</a>`
}

func (a *App) eventsPanel(verify string) string {
	a.mu.Lock()
	events := append([][2]string{}, a.events...)
	state := a.receiverState
	a.mu.Unlock()
	notice := ""
	switch verify {
	case "sent":
		notice = `<p class="notice">A verification event was requested; it appears below when the transmitter sends it.</p>`
	case "refused":
		notice = `<p class="problem">The transmitter refused the verification request.</p>`
	}
	items := ""
	for i := len(events) - 1; i >= 0; i-- {
		class := ""
		if strings.Contains(strings.ToLower(events[i][0]), "verification") {
			class = ` class="log-item"`
		}
		items += "<li" + class + "><p>" + esc(events[i][0]) + "</p></li>"
	}
	if items == "" {
		items = `<li class="empty">No CAEP or RISC event yet.</li>`
	}
	return notice + "<p><small>Shared Signals: " + esc(state) + "</small></p>" +
		`<form id="verify-form" method="post" action="/signals/verify"><button type="submit">Ask for a verification event</button></form>` +
		`<ul class="log" id="log">` + items + `</ul>`
}

func (a *App) policyPanel() string {
	return policyFragment(a.pepObject())
}

func policyFragment(status any) string {
	if status == nil {
		return "<h2>Policy enforcement</h2><p>No policy enforcement point is configured.</p>"
	}
	raw, err := json.Marshal(status)
	if err != nil {
		return "<h2>Policy enforcement</h2><p>The policy enforcement point did not report its status.</p>"
	}
	var doc map[string]any
	if json.Unmarshal(raw, &doc) != nil {
		return "<h2>Policy enforcement</h2><p>The policy enforcement point did not report its status.</p>"
	}
	local := false
	if mode, ok := doc["Mode"].(string); ok && mode == "local" {
		local = true
	}
	decisions := pepRow("Decisions", pepText(doc["Decisions"])) +
		pepRow("Allowed", pepText(doc["Allowed"])) +
		pepRow("Denied", pepText(doc["Refused"])) +
		pepRow("Unavailable (no decision; refused)", pepText(doc["Unavailable"])) +
		pepRow("Stopped by an obligation", pepText(doc["Undischargeable"])) +
		pepRow("Mean time per decision", pepMicros(doc["MeanDecisionMicros"])) +
		pepRow("Slowest decision", pepMicros(doc["MaxDecisionMicros"]))
	if !local {
		decisions += pepRow("Permit cache", pepText(doc["PermitCacheEntries"])+" held, "+pepText(doc["PermitCacheHits"])+" answered from it")
	}
	held := "— (central mode: iya-sts decides)"
	if local {
		held = pepText(doc["PolicyCount"])
	}
	policy := pepRow("Policies held", held) +
		pepRow("Last policy update", pepWhen(doc["SincePolicyUpdate"], true)) +
		pepRow("Last pull (changed or not)", pepWhen(doc["SinceLastPull"], true)) +
		pepRow("Next scheduled pull", pepWhen(doc["UntilNextPull"], false)) +
		pepRow("Pulls", pepText(doc["Pulls"])+" ("+pepText(doc["PullsChanged"])+" brought changes, "+pepText(doc["PullFailures"])+" failed)") +
		pepRow("Policy-change events", pepText(doc["EventsReceived"])+" acted on, "+pepText(doc["EventsIgnored"])+" for another PEP; last "+pepWhen(doc["SinceLastEvent"], true)) +
		pepRow("Catalogue claims sent", pepText(doc["CatalogueSubjectProperties"]))
	if local {
		policy += pepRow("Policy set version", pepText(doc["SyncToken"]))
	}
	policy += pepRow("Catalogue version", pepText(doc["CatalogueToken"]))
	up := strings.TrimPrefix(pepWhen(doc["Uptime"], false), "in ")
	thePEP := pepRow("Name", pepText(doc["Name"])) +
		pepRow("Mode", pepText(doc["Mode"])) +
		pepRow("Application", pepText(doc["Application"])) +
		pepRow("iya-sts", pepText(doc["PDPURL"])) +
		pepRow("Registered", pepText(doc["Registered"])) +
		pepRow("Running", pepText(doc["Running"])+" (up "+up+")") +
		pepRow("Policy-change events on the stream", pepText(doc["EventStream"])) +
		pepRow("Protocol version", pepText(doc["ProtocolVersion"])) +
		pepRow("Key thumbprint", pepText(doc["KeyThumbprint"]))
	control := pepRow("Heartbeats", pepText(doc["Heartbeats"])+" ("+pepText(doc["HeartbeatFailures"])+" failed)") +
		pepRow("Last heartbeat", pepWhen(doc["SinceLastHeartbeat"], true)) +
		pepRow("Next heartbeat", pepWhen(doc["UntilNextHeartbeat"], false)) +
		pepRow("Registrations", pepText(doc["Registrations"])) +
		pepRow("Decision records", pepText(doc["RecordsQueued"])+" queued, "+pepText(doc["RecordsShipped"])+" sent, "+pepText(doc["RecordsDropped"])+" dropped")
	out := "<h2>Policy enforcement</h2>"
	if text, ok := doc["LastError"].(string); ok && text != "" {
		out += `<details class="card pane" id="pep-problems" open><summary><h2>Problems</h2></summary><p class="problem">` + html.EscapeString(text) + `</p></details>`
	}
	out += pepPane("pep-decisions", "Decisions", decisions)
	out += pepPane("pep-cached-policy", "Cached policy", policy)
	out += pepPane("pep-the-pep", "The PEP", thePEP)
	out += pepPane("pep-control-plane", "Control plane", control)
	return out
}

func pepPane(id, title, rows string) string {
	return `<details class="card pane" id="` + id + `" open><summary><h2>` + html.EscapeString(title) + `</h2></summary><table class="facts">` + rows + `</table></details>`
}

func pepRow(label, value string) string {
	return "<tr><th>" + html.EscapeString(label) + "</th><td>" + html.EscapeString(value) + "</td></tr>"
}

func pepText(value any) string {
	switch v := value.(type) {
	case nil:
		return "—"
	case string:
		if v == "" {
			return "—"
		}
		return v
	case bool:
		if v {
			return "yes"
		}
		return "no"
	case float64:
		if v == float64(int64(v)) {
			return fmt.Sprintf("%d", int64(v))
		}
		return fmt.Sprint(v)
	case int:
		return fmt.Sprintf("%d", v)
	case int64:
		return fmt.Sprintf("%d", v)
	case json.Number:
		return v.String()
	default:
		return fmt.Sprint(v)
	}
}

func pepNumber(value any) (int64, bool) {
	switch n := value.(type) {
	case float64:
		return int64(n), true
	case int:
		return int64(n), true
	case int64:
		return n, true
	case json.Number:
		i, err := n.Int64()
		if err != nil {
			return 0, false
		}
		return i, true
	default:
		return 0, false
	}
}

func pepWhen(value any, ago bool) string {
	n, ok := pepNumber(value)
	if !ok {
		return "—"
	}
	seconds := n / 1000
	if seconds == 0 {
		if ago {
			return "just now"
		}
		return "now"
	}
	var text string
	if seconds < 120 {
		text = fmt.Sprintf("%d s", seconds)
	} else if seconds < 7200 {
		text = fmt.Sprintf("%d min %d s", seconds/60, seconds%60)
	} else {
		text = fmt.Sprintf("%d h %d min", seconds/3600, (seconds%3600)/60)
	}
	if ago {
		return text + " ago"
	}
	return "in " + text
}

func pepMicros(value any) string {
	n, ok := pepNumber(value)
	if !ok {
		return "—"
	}
	if n >= 1000 {
		return fmt.Sprintf("%.1f ms", float64(n)/1000)
	}
	return fmt.Sprintf("%d µs", n)
}

func (a *App) verify(sid string) (int, []header, []byte) {
	if a.session(sid) == nil {
		return 303, []header{{"location", "/"}, {"cache-control", "no-store"}}, nil
	}
	a.mu.Lock()
	before := verificationCount(a.events)
	receiver := a.Receiver
	a.mu.Unlock()
	outcome := "refused"
	if receiver != nil {
		if err := receiver.Verify(fmt.Sprintf("demo-%d", time.Now().UnixNano())); err != nil {
			fmt.Fprintf(os.Stderr, "ssf: verification request refused: %v\n", err)
		} else {
			outcome = "sent"
		}
	}
	if outcome == "sent" {
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			a.mu.Lock()
			got := verificationCount(a.events)
			a.mu.Unlock()
			if got > before {
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	return 303, []header{{"location", "/?tab=events&verify=" + outcome}, {"cache-control", "no-store"}}, nil
}

func verificationCount(events [][2]string) int {
	count := 0
	for _, event := range events {
		if strings.Contains(strings.ToLower(event[0]), "verification") {
			count++
		}
	}
	return count
}

func shell(main string, who *wsfed.Login) string {
	nav := `<nav class="site-nav" aria-label="Demo pages"><a href="/">Home</a><a href="/orders/42">Order 42</a><a href="/attribute-protected">Attribute-protected</a></nav>`
	return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>WS-Federation</title><link rel="stylesheet" href="/styles.css"></head><body>` +
		`<header class="topbar"><a href="/">wsfed-caep-go demo</a>` + nav + `</header><main>` + main + `</main></body></html>`
}

func attributeNamed(login *wsfed.Login, names ...string) string {
	if login == nil || login.Attributes == nil {
		return ""
	}
	keys := make([]string, 0, len(login.Attributes))
	for key := range login.Attributes {
		keys = append(keys, key)
	}
	sortStrings(keys)
	for _, wanted := range names {
		for _, key := range keys {
			last := key
			if slash := strings.LastIndex(last, "/"); slash >= 0 {
				last = last[slash+1:]
			}
			if colon := strings.LastIndex(last, ":"); colon >= 0 {
				last = last[colon+1:]
			}
			if hash := strings.LastIndex(last, "#"); hash >= 0 {
				last = last[hash+1:]
			}
			label := ""
			if login.AttributeFriendlyNames != nil {
				label = login.AttributeFriendlyNames[key]
			}
			if !strings.EqualFold(last, wanted) && !strings.EqualFold(label, wanted) {
				continue
			}
			for _, value := range login.Attributes[key] {
				if value != "" {
					return value
				}
			}
		}
	}
	return ""
}

func displayName(login *wsfed.Login) string {
	if name := attributeNamed(login, "username", "upn", "name", "preferred_username"); name != "" {
		return name
	}
	if login == nil {
		return ""
	}
	return login.NameID
}

func sortStrings(values []string) {
	for i := 1; i < len(values); i++ {
		for j := i; j > 0 && values[j] < values[j-1]; j-- {
			values[j], values[j-1] = values[j-1], values[j]
		}
	}
}

func addSubjectsOf(ssf map[string]any) (*bool, error) {
	if ssf == nil {
		return nil, nil
	}
	raw, present := ssf["addSubjects"]
	if !present || raw == nil {
		return nil, nil
	}
	value, ok := raw.(bool)
	if !ok {
		return nil, fmt.Errorf("ssf.addSubjects must be true or false")
	}
	return &value, nil
}

func strPtr(value string) *string { return &value }

func tokenURL(n int) string {
	buf := make([]byte, n)
	_, _ = rand.Read(buf)
	return base64.RawURLEncoding.EncodeToString(buf)
}

// Serve answers GET /healthz before the identity provider is reachable.
func Serve(port int, getApp func() (*App, error)) error {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			w.Header().Set("content-type", "text/plain")
			w.WriteHeader(200)
			_, _ = w.Write([]byte("ok"))
			return
		}
		app, err := getApp()
		if err != nil {
			w.Header().Set("content-type", "text/plain")
			w.WriteHeader(503)
			_, _ = io.WriteString(w, "not ready: "+err.Error()+"\n")
			return
		}
		body, _ := io.ReadAll(r.Body)
		headers := map[string]string{}
		for name, values := range r.Header {
			if len(values) > 0 {
				headers[strings.ToLower(name)] = values[0]
			}
		}
		status, fields, payload := app.Handle(r.Method, r.URL.RequestURI(), headers, body)
		for _, field := range fields {
			w.Header().Add(field.Name, field.Value)
		}
		w.Header().Set("content-length", fmt.Sprintf("%d", len(payload)))
		w.WriteHeader(status)
		_, _ = w.Write(payload)
	})
	ln, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", port))
	if err != nil {
		return err
	}
	fmt.Printf("wsfed-caep demo on port %d\n", port)
	return http.Serve(ln, mux)
}

func publicURL(argv []string) (string, bool, error) {
	given := os.Getenv("PUBLIC_URL") != ""
	public := strings.TrimRight(os.Getenv("PUBLIC_URL"), "/")
	for i := 0; i < len(argv); i++ {
		if argv[i] == "--public-url" {
			if i+1 >= len(argv) || argv[i+1] == "" {
				return "", false, fmt.Errorf("--public-url is empty")
			}
			public = strings.TrimRight(argv[i+1], "/")
			given = true
			i++
		}
	}
	return public, given, nil
}

func configPath(argv []string) string {
	configured := os.Getenv("WSFED_CONFIG")
	for i := 0; i < len(argv); i++ {
		if argv[i] == "--config" && i+1 < len(argv) {
			configured = argv[i+1]
		}
	}
	if configured == "" {
		return "demo/wsfed.json"
	}
	return configured
}

func loopback(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

func onPort(raw string, port int) string {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Hostname() == "" || !loopback(parsed.Hostname()) {
		return raw
	}
	host := parsed.Hostname()
	if strings.Contains(host, ":") {
		parsed.Host = fmt.Sprintf("[%s]:%d", host, port)
	} else {
		parsed.Host = fmt.Sprintf("%s:%d", host, port)
	}
	return parsed.String()
}

func moveOrigin(value, public string) string {
	base, err := url.Parse(public)
	if err != nil {
		return value
	}
	if !strings.HasSuffix(public, "/") {
		base, _ = url.Parse(public + "/")
	}
	next, err := url.Parse(value)
	if err != nil || base == nil || next.Scheme == "" || next.Host == "" {
		return value
	}
	host := base.Hostname()
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if base.Port() != "" {
		host = host + ":" + base.Port()
	}
	next.Scheme = base.Scheme
	next.Host = host
	return next.String()
}

// EndpointsFor rewrites a loopback realm and reply URL onto port, or onto an explicit public origin.
func EndpointsFor(realm, reply, public string, given bool, port int) (string, string) {
	if given && public != "" {
		return moveOrigin(realm, public), moveOrigin(reply, public)
	}
	if port > 0 {
		return onPort(realm, port), onPort(reply, port)
	}
	return realm, reply
}

// BuildOnce wraps the App's builder for Serve. The App is built by the
// first request that finds the configuration ready, and only once:
// concurrent first requests wait for that one build and share its App. A
// failed build is not kept, so a request after the install script has run
// builds it then.
func BuildOnce(build func() (*App, error)) func() (*App, error) {
	var mu sync.Mutex
	var built *App
	return func() (*App, error) {
		mu.Lock()
		defer mu.Unlock()
		if built != nil {
			return built, nil
		}
		app, err := build()
		if err != nil {
			return nil, err
		}
		built = app
		return app, nil
	}
}

// Main runs the demo HTTP server.
func Main(argv []string) int {
	port := 3000
	if text := os.Getenv("PORT"); text != "" {
		if n, err := strconv.Atoi(text); err == nil {
			port = n
		}
	}
	for i, arg := range argv {
		if arg == "--port" && i+1 < len(argv) {
			if n, err := strconv.Atoi(argv[i+1]); err == nil {
				port = n
			}
		}
	}
	public, given, err := publicURL(argv)
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return 1
	}
	path := configPath(argv)
	err = Serve(port, BuildOnce(func() (*App, error) {
		party, raw, err := LoadParty(path, port, public, given)
		if err != nil {
			return nil, err
		}
		app := New(party, nil)
		ssfBlock, _ := raw["ssf"].(map[string]any)
		transmitterOf, _ := ssfBlock["transmitter"].(string)
		certPEM, keyPEM, hasTLS := party.Config.SsfTLSClient()
		addSubjects, addErr := addSubjectsOf(ssfBlock)
		switch {
		case raw["signals"] == false:
			app.SetReceiverState("not configured (signals are off)")
		case transmitterOf == "":
			app.SetReceiverState("not configured (no ssf block in the configuration file)")
		case addErr != nil:
			app.SetReceiverState("not running: " + addErr.Error())
		case !hasTLS:
			app.SetReceiverState("not running: no TLS client identity")
		}
		if raw["signals"] != false && addErr == nil {
			if ssf := ssfBlock; ssf != nil {
				transmitter, _ := ssf["transmitter"].(string)
				if transmitter != "" && hasTLS {
					interval := 5000
					switch n := ssf["pollIntervalMs"].(type) {
					case float64:
						if n > 0 {
							interval = int(n)
						}
					case json.Number:
						if parsed, err := n.Int64(); err == nil && parsed > 0 {
							interval = int(parsed)
						}
					}
					tls := &wsfed.TLSConfig{CA: party.Config.IdPCA, Cert: certPEM, Key: keyPEM}
					receiver, err := wsfed.NewSignalsReceiver(transmitter, func(ids []string, _ *wsfed.SignalEvent) error {
						for _, id := range ids {
							app.Drop(id)
						}
						return nil
					}, &wsfed.ReceiverOptions{TLS: tls, PollIntervalMs: interval, AddSubjects: addSubjects, Pep: party.EmbeddedPEP()})
					if err != nil {
						app.SetReceiverState("not running: " + err.Error())
						fmt.Printf("ssf: not started: %s\n", err.Error())
					} else {
						receiver.On("*", func(event *wsfed.SignalEvent) error {
							app.Remember(event)
							return nil
						})
						app.mu.Lock()
						app.Receiver = receiver
						app.mu.Unlock()
						if err := receiver.Start(); err != nil {
							app.mu.Lock()
							app.Receiver = nil
							app.mu.Unlock()
							app.SetReceiverState("not running: " + err.Error())
							fmt.Printf("ssf: not started: %s\n", err.Error())
						} else {
							streamID, _ := receiver.Stream()["stream_id"].(string)
							app.SetReceiverState("polling stream " + streamID + " at " + transmitter)
						}
					}
				}
			}
		}
		return app, nil
	}))
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return 1
	}
	return 0
}

// LoadParty reads the configuration and follows PORT or PUBLIC_URL.
func LoadParty(path string, port int, public string, given bool) (*wsfed.RelyingParty, map[string]any, error) {
	rawBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	var raw map[string]any
	if err := json.Unmarshal(rawBytes, &raw); err != nil {
		return nil, nil, err
	}
	realm, _ := raw["realm"].(string)
	reply, _ := raw["replyUrl"].(string)
	realm, reply = EndpointsFor(realm, reply, public, given, port)
	overrides := map[string]any{}
	if realm != "" {
		overrides["realm"] = realm
	}
	if reply != "" {
		overrides["replyUrl"] = reply
	}
	party, err := wsfed.FromFile(path, overrides)
	if err != nil {
		return nil, raw, err
	}
	return party, raw, nil
}
