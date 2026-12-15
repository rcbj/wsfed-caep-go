// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package demo

import (
	"encoding/json"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rcbj/wsfed-caep-go/stubidp"
	"github.com/rcbj/wsfed-caep-go/wsfed"
)

func testApp(t *testing.T) *App {
	t.Helper()
	rp, err := wsfed.Create(map[string]any{
		"realm": "https://rp.test/", "replyUrl": "https://rp.test/wsfed",
		"privateKey": stubidp.RPKey, "certificate": stubidp.RPCert,
		"idpMetadata": stubidp.IdPMetadata(nil),
	}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return New(rp, nil)
}

func personLogin(name string) *wsfed.Login {
	return &wsfed.Login{
		NameID: name,
		Attributes: map[string][]string{
			wsfed.DefaultSubjectAttribute:                                        {"urn:uuid:" + name},
			"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress": {name + "@example.com"},
		},
	}
}

func setCookie(fields []header, name string) string {
	for _, field := range fields {
		if strings.EqualFold(field.Name, "set-cookie") && strings.HasPrefix(field.Value, name+"=") {
			value, _, _ := strings.Cut(strings.TrimPrefix(field.Value, name+"="), ";")
			return value
		}
	}
	return ""
}

// signIn runs one user's whole sign-in through Handle and answers the
// signed sid cookie.
func signIn(a *App, user string) (string, error) {
	status, fields, _ := a.Handle("GET", "/login", map[string]string{}, nil)
	if status != 302 {
		return "", errors.New("login answered " + strconv.Itoa(status))
	}
	var location string
	for _, field := range fields {
		if field.Name == "location" {
			location = field.Value
		}
	}
	parsed, _ := url.Parse(location)
	pending := setCookie(fields, "wsfed_caep_go_pending")
	made, err := stubidp.SignedAssertion(&stubidp.AssertionOptions{NameID: user})
	if err != nil {
		return "", err
	}
	result, err := stubidp.WResult(&stubidp.WResultOptions{Token: &made.XML})
	if err != nil {
		return "", err
	}
	form := url.Values{"wa": {"wsignin1.0"}, "wresult": {result}, "wctx": {parsed.Query().Get("wctx")}}
	status, fields, body := a.Handle("POST", "/wsfed", map[string]string{
		"content-type": "application/x-www-form-urlencoded", "cookie": "wsfed_caep_go_pending=" + pending,
	}, []byte(form.Encode()))
	if status != 303 {
		return "", errors.New("reply answered " + strconv.Itoa(status) + ": " + string(body))
	}
	return setCookie(fields, "wsfed_caep_go_sid"), nil
}

func liveOf(a *App, sid string) map[string]any {
	_, _, body := a.Handle("GET", "/live-status", map[string]string{"cookie": "wsfed_caep_go_sid=" + sid}, nil)
	var live map[string]any
	_ = json.Unmarshal(body, &live)
	return live
}

// Eight users sign in at once and poll /live-status with their own cookie:
// each sees only their own sign-in, and one user's sign-out leaves the
// others signed in.
func TestConcurrencyManyUsersShareTheDemo(t *testing.T) {
	a := testApp(t)
	const n = 8
	sids := make([]string, n)
	errs := make([]error, n)
	var wrong int64
	var ready, done sync.WaitGroup
	gate := make(chan struct{})
	ready.Add(n)
	done.Add(n)
	for g := 0; g < n; g++ {
		go func(g int) {
			defer done.Done()
			ready.Done()
			<-gate
			user := "user-" + strconv.Itoa(g)
			sids[g], errs[g] = signIn(a, user)
			for i := 0; i < 20; i++ {
				live := liveOf(a, sids[g])
				if live["signedIn"] != true || live["subject"] != user {
					atomic.AddInt64(&wrong, 1)
				}
			}
		}(g)
	}
	ready.Wait()
	close(gate)
	done.Wait()
	for g, err := range errs {
		if err != nil {
			t.Fatalf("user %d: %v", g, err)
		}
	}
	if wrong != 0 {
		t.Fatalf("%d /live-status answers were not the caller's own sign-in", wrong)
	}
	a.Handle("POST", "/logout", map[string]string{"cookie": "wsfed_caep_go_sid=" + sids[0]}, nil)
	for g := 0; g < n; g++ {
		if signedIn := liveOf(a, sids[g])["signedIn"] == true; signedIn != (g != 0) {
			t.Fatalf("after user-0 signed out, user %d signedIn=%v", g, signedIn)
		}
	}
}

// Alice and Bob are signed in. A session-revoked about Carol, who is not,
// must not end their sessions.
func TestConcurrencyUnmatchedRevocationLeavesEveryone(t *testing.T) {
	a := testApp(t)
	a.addSession("alice", personLogin("alice"))
	a.addSession("bob", personLogin("bob"))
	a.Remember(&wsfed.SignalEvent{Type: wsfed.Event["session_revoked"], Subject: map[string]string{"person": "urn:uuid:carol"}})
	if a.session("alice") == nil || a.session("bob") == nil {
		t.Fatal("a session-revoked about carol ended another user's session")
	}
}

// A revocation by person or email ends that user's sessions only, while
// sign-ins and other revocations race it.
func TestConcurrencyRevocationEndsOnlyTheNamedUser(t *testing.T) {
	a := testApp(t)
	for _, name := range []string{"alice", "bob", "carol"} {
		a.addSession(name, personLogin(name))
		a.addSession(name+"-2", personLogin(name))
	}
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			a.addSession("dave-"+strconv.Itoa(g), personLogin("dave"))
			a.Remember(&wsfed.SignalEvent{Type: wsfed.Event["session_revoked"], Subject: map[string]string{"person": "urn:uuid:nobody"}})
		}(g)
	}
	a.Remember(&wsfed.SignalEvent{Type: wsfed.Event["session_revoked"], Subject: map[string]string{"person": "urn:uuid:alice"}})
	a.Remember(&wsfed.SignalEvent{Type: wsfed.Event["session_revoked"], Subject: map[string]string{"email": "BOB@example.com"}})
	wg.Wait()
	for id, want := range map[string]bool{"alice": false, "alice-2": false, "bob": false, "bob-2": false, "carol": true, "carol-2": true, "dave-3": true} {
		if got := a.session(id) != nil; got != want {
			t.Fatalf("%s present=%v, want %v", id, got, want)
		}
	}
}

// Sixteen first requests at once build the App once and share it; a failed
// build is retried by the next request.
func TestConcurrencyFirstRequestsBuildTheAppOnce(t *testing.T) {
	var builds int64
	failFirst := int64(1)
	get := BuildOnce(func() (*App, error) {
		if atomic.AddInt64(&failFirst, -1) >= 0 {
			return nil, errors.New("not configured yet")
		}
		atomic.AddInt64(&builds, 1)
		time.Sleep(20 * time.Millisecond)
		return testApp(t), nil
	})
	if _, err := get(); err == nil {
		t.Fatal("the first build was meant to fail")
	}
	apps := make([]*App, 16)
	var wg sync.WaitGroup
	for g := range apps {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			apps[g], _ = get()
		}(g)
	}
	wg.Wait()
	if builds != 1 {
		t.Fatalf("%d Apps were built", builds)
	}
	for g, app := range apps {
		if app == nil || app != apps[0] {
			t.Fatalf("request %d got another App", g)
		}
	}
}

// A demo session lasts SessionLifetime, or until the assertion's
// SessionNotOnOrAfter when that is sooner, and a new sign-in sweeps the
// expired ones so the map cannot grow without bound.
func TestDemoSessionsExpireAndAreSwept(t *testing.T) {
	a := testApp(t)
	soon := time.Now().Add(time.Hour)
	short := personLogin("short")
	short.SessionNotOnOrAfter = &soon
	if expires := a.addSession("short", short); !expires.Equal(soon) {
		t.Fatalf("SessionNotOnOrAfter was not honoured: %v", expires)
	}
	if expires := a.addSession("long", personLogin("long")); time.Until(expires) < SessionLifetime-time.Minute {
		t.Fatalf("a session lasts %v, want %v", time.Until(expires), SessionLifetime)
	}
	a.mu.Lock()
	for _, id := range []string{"short", "long"} {
		a.sessions[id].expires = time.Now().Add(-time.Second)
	}
	a.mu.Unlock()
	if a.session("short") != nil {
		t.Fatal("an expired session was answered")
	}
	a.addSession("fresh", personLogin("fresh"))
	a.mu.Lock()
	held := len(a.sessions)
	a.mu.Unlock()
	if held != 1 {
		t.Fatalf("%d sessions held after the sweep, want 1", held)
	}
}
