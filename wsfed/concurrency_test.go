// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package wsfed_test

// The concurrency suite. Goroutines are released together and rounds are
// repeated so that `go test -race` sees a data race; each test takes a few
// seconds at most. CI runs it with -race, with and without -tags iyapep.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rcbj/wsfed-caep-go/stubidp"
	"github.com/rcbj/wsfed-caep-go/wsfed"
)

// release starts n goroutines at once and waits for them all.
func release(n int, body func(g int)) {
	var ready, done sync.WaitGroup
	gate := make(chan struct{})
	ready.Add(n)
	done.Add(n)
	for g := 0; g < n; g++ {
		go func(g int) {
			defer done.Done()
			ready.Done()
			<-gate
			body(g)
		}(g)
	}
	ready.Wait()
	close(gate)
	done.Wait()
}

// Sixteen users' replies arrive at once on one RelyingParty; each sign-in
// is that user's.
func TestConcurrencyManyUsersSignInAtOnce(t *testing.T) {
	rp := mustRP(t, cfg(nil, nil))
	const n = 16
	logins := make([]*wsfed.Login, n)
	errs := make([]error, n)
	release(n, func(i int) {
		request, err := rp.Login(&wsfed.LoginOptions{RelayState: str("/")})
		if err != nil {
			errs[i] = err
			return
		}
		made, _ := stubidp.SignedAssertion(&stubidp.AssertionOptions{NameID: "user-" + strconv.Itoa(i)})
		result, _ := stubidp.WResult(&stubidp.WResultOptions{Token: &made.XML})
		logins[i], errs[i] = post(rp, result, &request.ID, &request.Wctx, nil)
	})
	for i := 0; i < n; i++ {
		if errs[i] != nil {
			t.Fatalf("user %d: %v", i, errs[i])
		}
		if logins[i].NameID != "user-"+strconv.Itoa(i) {
			t.Fatalf("user %d signed in as %s", i, logins[i].NameID)
		}
	}
}

// One reply delivered by eight goroutines at once is accepted once, over
// many rounds.
func TestConcurrencyAReplyIsConsumedOnce(t *testing.T) {
	rp := mustRP(t, cfg(nil, nil))
	for round := 0; round < 20; round++ {
		request, _ := rp.Login(&wsfed.LoginOptions{})
		result, _ := stubidp.WResult(nil)
		var wins int64
		release(8, func(int) {
			if _, err := post(rp, result, &request.ID, &request.Wctx, nil); err == nil {
				atomic.AddInt64(&wins, 1)
			}
		})
		if wins != 1 {
			t.Fatalf("round %d: %d goroutines accepted one reply", round, wins)
		}
	}
}

// RefreshMetadata while requests are served: no data race, and every
// request sees a whole document.
func TestConcurrencyRefreshMetadataWhileServing(t *testing.T) {
	rp := mustRP(t, cfg(nil, nil))
	var failures int64
	release(9, func(g int) {
		for i := 0; i < 20; i++ {
			if g == 0 {
				if _, err := rp.RefreshMetadata(); err != nil {
					atomic.AddInt64(&failures, 1)
				}
				continue
			}
			if _, err := rp.Login(&wsfed.LoginOptions{}); err != nil {
				atomic.AddInt64(&failures, 1)
			}
			if meta := rp.Idp(); meta == nil || meta.EntityID != stubidp.IdPEntity {
				atomic.AddInt64(&failures, 1)
			}
		}
	})
	if failures != 0 {
		t.Fatalf("%d requests failed while the metadata was refreshed", failures)
	}
}

// The replay cache records each assertion id once.
func TestConcurrencyReplayCacheRecordsOnce(t *testing.T) {
	cache := wsfed.NewMemoryReplayCache(0)
	for round := 0; round < 50; round++ {
		id := "_a" + strconv.Itoa(round)
		var fresh int64
		release(8, func(int) {
			if seen, err := cache.CheckAndRecord(id, time.Now().Add(time.Minute)); err == nil && !seen {
				atomic.AddInt64(&fresh, 1)
			}
		})
		if fresh != 1 {
			t.Fatalf("round %d: %d goroutines recorded one assertion id", round, fresh)
		}
	}
}

// The session index under concurrent add, take and find loses nothing.
func TestConcurrencySessionIndexUnderConcurrentUse(t *testing.T) {
	index := wsfed.NewMemorySessionIndex(0)
	const n = 16
	var wrong int64
	release(n, func(g int) {
		person := "urn:uuid:p" + strconv.Itoa(g)
		for i := 0; i < 100; i++ {
			id := "L-" + strconv.Itoa(g) + "-" + strconv.Itoa(i)
			index.Add(wsfed.Session{LocalID: id, Person: person})
			if !index.Contains(id) {
				atomic.AddInt64(&wrong, 1)
			}
			if i%2 == 1 {
				if _, ok := index.Take(id); !ok {
					atomic.AddInt64(&wrong, 1)
				}
			}
			_ = index.ByPerson(person)
		}
	})
	if wrong != 0 {
		t.Fatalf("%d lost entries", wrong)
	}
	for g := 0; g < n; g++ {
		if got := len(index.ByPerson("urn:uuid:p" + strconv.Itoa(g))); got != 50 {
			t.Fatalf("person %d has %d sessions, want 50", g, got)
		}
	}
}

// subjectStub is a transmitter with Add Subject and Remove Subject that
// records, in order, which was last asked for each subject.
type subjectStub struct {
	mu     sync.Mutex
	last   map[string]string
	server *httptest.Server
}

func newSubjectStub(t *testing.T) *subjectStub {
	t.Helper()
	stub := &subjectStub{last: map[string]string{}}
	stub.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		base := stub.server.URL
		body, _ := readBody(r)
		switch r.URL.Path {
		case "/.well-known/ssf-configuration":
			writeJSON(w, 200, map[string]any{
				"issuer": base, "jwks_uri": base + "/jwks", "configuration_endpoint": base + "/ssf/stream",
				"add_subject_endpoint": base + "/ssf/add", "remove_subject_endpoint": base + "/ssf/remove",
				"delivery_methods_supported": []string{"urn:ietf:rfc:8936"},
			})
		case "/jwks":
			writeJSON(w, 200, map[string]any{"keys": []any{}})
		case "/ssf/stream":
			if r.Method == "GET" {
				writeJSON(w, 200, []any{})
				return
			}
			writeJSON(w, 201, map[string]any{"stream_id": "s1", "aud": "my-app",
				"delivery": map[string]any{"method": "urn:ietf:rfc:8936", "endpoint_url": base + "/ssf/poll"}})
		case "/ssf/add", "/ssf/remove":
			var parsed map[string]any
			_ = json.Unmarshal(body, &parsed)
			subject, _ := parsed["subject"].(map[string]any)
			stub.mu.Lock()
			stub.last[strOf(subject["sub"])] = strings.TrimPrefix(r.URL.Path, "/ssf/")
			stub.mu.Unlock()
			w.WriteHeader(204)
		case "/ssf/poll":
			writeJSON(w, 200, map[string]any{"sets": map[string]any{}, "moreAvailable": false})
		default:
			writeJSON(w, 404, map[string]any{})
		}
	}))
	t.Cleanup(stub.server.Close)
	return stub
}

func (s *subjectStub) lastFor(sub string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last[sub]
}

// Sessions of one person are tracked and untracked by many goroutines at
// once: half sign in and stay, half sign in and out. The transmitter's last
// word for that person is Add Subject while a session is tracked, and
// Remove Subject once none is.
func TestConcurrencyTrackAndUntrackKeepTheSubscription(t *testing.T) {
	stub := newSubjectStub(t)
	receiver, err := wsfed.NewSignalsReceiver(stub.server.URL, func([]string, *wsfed.SignalEvent) error { return nil },
		&wsfed.ReceiverOptions{PollIntervalMs: 60000, Log: quietLog{}})
	if err != nil {
		t.Fatal(err)
	}
	if err := receiver.Start(); err != nil {
		t.Fatal(err)
	}
	defer receiver.Stop()
	for round := 0; round < 100; round++ {
		release(8, func(g int) {
			id := "L-" + strconv.Itoa(round) + "-" + strconv.Itoa(g)
			receiver.Track(id, loginOf("alice", "IDP"), nil)
			if g%2 == 1 {
				receiver.Untrack(id)
			}
		})
		if got := stub.lastFor("urn:uuid:alice"); got != "add" {
			t.Fatalf("round %d: four sessions are tracked, and the transmitter was last told %q", round, got)
		}
		for g := 0; g < 8; g += 2 {
			receiver.Untrack("L-" + strconv.Itoa(round) + "-" + strconv.Itoa(g))
		}
		if got := stub.lastFor("urn:uuid:alice"); got != "remove" {
			t.Fatalf("round %d: no session is tracked, and the transmitter was last told %q", round, got)
		}
	}
}

// A session-revoked for alice while alice and bob are signed in ends
// alice's sessions only, with polls racing each other.
func TestConcurrencyRevocationForOneUserEndsOnlyTheirSessions(t *testing.T) {
	stub := newStub(t)
	var mu sync.Mutex
	ended := map[string]bool{}
	receiver, err := wsfed.NewSignalsReceiver(stub.server.URL, func(ids []string, _ *wsfed.SignalEvent) error {
		mu.Lock()
		for _, id := range ids {
			ended[id] = true
		}
		mu.Unlock()
		return nil
	}, &wsfed.ReceiverOptions{PollIntervalMs: 60000, Log: quietLog{}})
	if err != nil {
		t.Fatal(err)
	}
	if err := receiver.Start(); err != nil {
		t.Fatal(err)
	}
	defer receiver.Stop()
	release(16, func(g int) {
		person := "alice"
		if g%2 == 1 {
			person = "bob"
		}
		receiver.Track("L-"+strconv.Itoa(g), loginOf(person, "IDP-"+strconv.Itoa(g)), nil)
	})
	stub.put(wsfed.Event["session_revoked"], map[string]any{"format": "iss_sub", "iss": stub.server.URL, "sub": "urn:uuid:alice"}, nil, nil, "", "")
	release(4, func(int) { _, _ = receiver.PollOnce() })
	mu.Lock()
	defer mu.Unlock()
	for g := 0; g < 16; g++ {
		id := "L-" + strconv.Itoa(g)
		if ended[id] != (g%2 == 0) {
			t.Fatalf("session %s (alice=%v) ended=%v", id, g%2 == 0, ended[id])
		}
	}
}

// Poll, Track, Stream and Stop racing each other end cleanly.
func TestConcurrencyPollAndStop(t *testing.T) {
	stub := newStub(t)
	for round := 0; round < 10; round++ {
		receiver, err := wsfed.NewSignalsReceiver(stub.server.URL, func([]string, *wsfed.SignalEvent) error { return nil },
			&wsfed.ReceiverOptions{PollIntervalMs: 1000, Log: quietLog{}})
		if err != nil {
			t.Fatal(err)
		}
		if err := receiver.Start(); err != nil {
			t.Fatal(err)
		}
		release(6, func(g int) {
			if g == 0 {
				receiver.Stop()
				return
			}
			_, _ = receiver.PollOnce()
			receiver.Track("p-"+strconv.Itoa(g), loginOf("p", "IDP"), nil)
			_ = receiver.Stream()
		})
		receiver.Stop()
	}
}
