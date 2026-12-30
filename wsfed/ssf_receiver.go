// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package wsfed

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

const pollMethod = "urn:ietf:rfc:8936"

// Logger receives receiver progress. Nil methods are skipped.
type Logger interface {
	Info(message string)
	Warn(message string)
	Error(message string)
}

type stdLog struct{}

func (stdLog) Info(message string)  { fmt.Println(message) }
func (stdLog) Warn(message string)  { fmt.Fprintln(os.Stderr, message) }
func (stdLog) Error(message string) { fmt.Fprintln(os.Stderr, message) }

// SignalEvent is one delivered security event.
type SignalEvent struct {
	Type     string
	Payload  any
	Subject  map[string]string
	JTI      string
	Sessions []string
	Ended    bool
	Iat      *float64
	Txn      *string
}

// EndFunc is called with the local sessions an event ends.
type EndFunc func(ids []string, event *SignalEvent) error

// HandlerFunc sees one event. A returned error is logged and the SET is still acknowledged.
type HandlerFunc func(event *SignalEvent) error

// TLSConfig is optional CA and mutual-TLS material for the transmitter.
type TLSConfig struct {
	CA   string
	Cert string
	Key  string
}

// ReceiverOptions tunes a poll receiver. Zero values take the defaults.
type ReceiverOptions struct {
	TLS              *TLSConfig
	Headers          func() map[string]string
	EventsRequested  []string
	EndOn            []string
	Index            *MemorySessionIndex
	SubjectAttribute string
	Description      string
	PollIntervalMs   int
	MaxEvents        int
	Log              Logger
	// AddSubjects nil means on. false does not call Add Subject or Remove Subject.
	AddSubjects *bool
	// Pep is the relying party's embedded PEP. When it wants policy events,
	// the receiver asks for pep-policies-changed and adds the application
	// subject at Start. The application is never removed. Pass
	// RelyingParty.EmbeddedPEP().
	Pep EmbeddedPEP
}

// SubjectsHealth is what Add Subject and Remove Subject have done. A call is
// never retried. LastError is the last refusal or failure, and holds no secret
// beyond the transmitter's own answer.
type SubjectsHealth struct {
	Added     int
	Removed   int
	Refused   int
	Failed    int
	LastError string
}

type flight struct {
	done   chan struct{}
	result bool
	err    error
}

// SignalsReceiver polls a Shared Signals transmitter. The relying party does not start one.
type SignalsReceiver struct {
	Transmitter string

	onEnd            EndFunc
	tls              *tlsMaterial
	headers          func() map[string]string
	eventsRequested  []string
	endOn            []string
	index            *MemorySessionIndex
	subjectAttribute string
	description      string
	pollIntervalMs   int
	maxEvents        int
	log              Logger
	addSubjects      bool
	embedded         EmbeddedPEP
	pepStream        *string
	subjectsMu       sync.Mutex
	// subjectLocks holds one lock per person tracked or forgotten right now.
	subjectLocksMu sync.Mutex
	subjectLocks   map[string]*subjectLock
	subjects       SubjectsHealth

	mu       sync.Mutex
	config   map[string]any
	stream   map[string]any
	keys     []map[string]any
	keysAt   time.Time
	running  bool
	ack      []string
	errs     map[string]map[string]string
	handlers map[string][]HandlerFunc
	inflight *flight
	stop     chan struct{}
	done     chan struct{}
	pollMu   sync.Mutex
}

// NewSignalsReceiver requires onEndSessions and an http(s) transmitter.
func NewSignalsReceiver(transmitter string, onEnd EndFunc, opts *ReceiverOptions) (*SignalsReceiver, error) {
	if onEnd == nil {
		return nil, fail("config", "onEndSessions is required")
	}
	if !(strings.HasPrefix(transmitter, "http://") || strings.HasPrefix(transmitter, "https://")) {
		return nil, fail("config", "transmitter must be an http(s) URL")
	}
	if opts == nil {
		opts = &ReceiverOptions{}
	}
	events := opts.EventsRequested
	if events == nil {
		events = append([]string{}, DefaultEventsRequested...)
	}
	endOn := opts.EndOn
	if endOn == nil {
		endOn = append([]string{}, DefaultEndingEvents...)
	}
	index := opts.Index
	if index == nil {
		index = NewMemorySessionIndex(0)
	}
	poll := opts.PollIntervalMs
	if poll == 0 {
		poll = 5000
	}
	maxEvents := opts.MaxEvents
	if maxEvents == 0 {
		maxEvents = 50
	}
	log := opts.Log
	if log == nil {
		log = stdLog{}
	}
	var tlsIn *tlsMaterial
	if opts.TLS != nil {
		tlsIn = &tlsMaterial{CA: opts.TLS.CA, Cert: opts.TLS.Cert, Key: opts.TLS.Key}
	}
	addSubjects := true
	if opts.AddSubjects != nil {
		addSubjects = *opts.AddSubjects
	}
	var embedded EmbeddedPEP
	if opts.Pep != nil {
		if opts.TLS != nil && opts.TLS.Key != "" {
			same, ok := opts.Pep.keyIs(opts.TLS.Key)
			if !ok {
				return nil, fail("config", "the receiver's TLS client key could not be thumbprinted, so it cannot be checked against pep.assertionKey")
			}
			if same {
				return nil, fail("config", "the receiver's TLS client key is pep.assertionKey; the PEP needs a key of its own")
			}
		}
		if opts.Pep.wantsEvents() {
			if !contains(events, policiesChangedEvent) {
				events = append(events, policiesChangedEvent)
			}
			embedded = opts.Pep
		}
	}
	receiver := &SignalsReceiver{
		Transmitter:      strings.TrimRight(transmitter, "/"),
		onEnd:            onEnd,
		tls:              tlsIn,
		headers:          opts.Headers,
		eventsRequested:  events,
		endOn:            endOn,
		index:            index,
		subjectAttribute: opts.SubjectAttribute,
		description:      opts.Description,
		pollIntervalMs:   poll,
		maxEvents:        maxEvents,
		log:              log,
		addSubjects:      addSubjects,
		embedded:         embedded,
		errs:             map[string]map[string]string{},
		handlers:         map[string][]HandlerFunc{},
	}
	if embedded != nil {
		kept := embedded
		receiver.On(policiesChangedEvent, func(event *SignalEvent) error {
			payload, _ := event.Payload.(map[string]any)
			kept.onPolicyEvent(payload)
			return nil
		})
	}
	return receiver, nil
}

// EventsRequested is the event types this receiver asks its stream for.
func (r *SignalsReceiver) EventsRequested() []string {
	if r == nil {
		return nil
	}
	return append([]string{}, r.eventsRequested...)
}

// IsTracked reports a session that is tracked, not past its expiry, and
// within the index's idle timeout and absolute lifetime (SetLifetimes).
func (r *SignalsReceiver) IsTracked(localID string) bool {
	if r == nil {
		return false
	}
	return r.index.Contains(localID)
}

// SubjectsHealth is what Add Subject and Remove Subject have done.
func (r *SignalsReceiver) SubjectsHealth() SubjectsHealth {
	if r == nil {
		return SubjectsHealth{}
	}
	r.subjectsMu.Lock()
	defer r.subjectsMu.Unlock()
	return r.subjects
}

// Stream is a copy of the poll stream, after Start.
func (r *SignalsReceiver) Stream() map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stream == nil {
		return nil
	}
	copied := make(map[string]any, len(r.stream))
	for key, value := range r.stream {
		copied[key] = value
	}
	return copied
}

// Track remembers a local session and, when Add Subject is on and the
// receiver is running, asks the transmitter to send events about that person.
// A refusal is counted and never fails the sign-in.
func (r *SignalsReceiver) Track(localID string, login *Login, expiresAt *time.Time) {
	session := TrackedFrom(localID, login, r.subjectAttribute, expiresAt)
	unlock := r.lockSubject(session)
	defer unlock()
	r.index.Add(session)
	r.subjectCall(true, session)
}

// Untrack forgets a local session. When it was the person's last one, the
// receiver asks the transmitter to stop sending events about them.
func (r *SignalsReceiver) Untrack(localID string) { r.forget(localID) }

func (r *SignalsReceiver) forget(localID string) {
	r.forgetCreatedBy(localID, time.Time{})
}

// forgetCreatedBy is forget for a session created at or before cutoff
// only (the zero time: any). It says whether a session held was removed:
// false when none was held, the one held was created after cutoff, or its
// slot did not open (it is removed, and is not reported as ended).
func (r *SignalsReceiver) forgetCreatedBy(localID string, cutoff time.Time) bool {
	session, opened, held, later := r.index.takeCreatedBy(localID, cutoff)
	if !held || later {
		return false
	}
	if !opened {
		// Removed, though it did not open: no subject to update, and not
		// one this event is reported to have ended.
		return false
	}
	// The check for the person's other sessions and the Remove Subject are
	// one step under the person's lock, which Track's Add Subject takes
	// too: a sign-in racing this sign-out either lands first, and is seen
	// here, or after the Remove, and adds the person again.
	unlock := r.lockSubject(session)
	defer unlock()
	var others []string
	if session.Person != "" {
		others = r.index.ByPerson(session.Person)
	} else if session.Email != "" {
		others = r.index.ByEmail(session.Email)
	}
	if len(others) == 0 {
		r.subjectCall(false, session)
	}
	return true
}

type subjectLock struct {
	mu   sync.Mutex
	refs int
}

// lockSubject serialises Track and forget for one person (or one email
// address when the session names no person) and returns the unlock.
func (r *SignalsReceiver) lockSubject(session Session) func() {
	key := ""
	if session.Person != "" {
		key = "person:" + session.Person
	} else if session.Email != "" {
		key = "email:" + strings.ToLower(session.Email)
	}
	if key == "" {
		return func() {}
	}
	r.subjectLocksMu.Lock()
	if r.subjectLocks == nil {
		r.subjectLocks = map[string]*subjectLock{}
	}
	lock := r.subjectLocks[key]
	if lock == nil {
		lock = &subjectLock{}
		r.subjectLocks[key] = lock
	}
	lock.refs++
	r.subjectLocksMu.Unlock()
	lock.mu.Lock()
	return func() {
		lock.mu.Unlock()
		r.subjectLocksMu.Lock()
		lock.refs--
		if lock.refs == 0 {
			delete(r.subjectLocks, key)
		}
		r.subjectLocksMu.Unlock()
	}
}

func subjectOfSession(session Session, issuer string) map[string]any {
	if session.Person != "" && issuer != "" {
		return map[string]any{"format": "iss_sub", "iss": issuer, "sub": session.Person}
	}
	if session.Email != "" {
		return map[string]any{"format": "email", "email": session.Email}
	}
	return nil
}

func (r *SignalsReceiver) subjectCall(add bool, session Session) {
	r.mu.Lock()
	running := r.running
	issuer := stringOf(r.config["issuer"])
	r.mu.Unlock()
	if !r.addSubjects || !running {
		return
	}
	subject := subjectOfSession(session, issuer)
	if subject == nil {
		return
	}
	r.sendSubject(add, subject)
}

// sendSubject posts Add Subject or Remove Subject once. Skipped without an
// endpoint or a stream id. Never retried, never an error to the caller.
func (r *SignalsReceiver) sendSubject(add bool, subject map[string]any) {
	r.mu.Lock()
	name := "remove_subject_endpoint"
	if add {
		name = "add_subject_endpoint"
	}
	endpoint := stringOf(r.config[name])
	streamID := stringOf(r.stream["stream_id"])
	r.mu.Unlock()
	if endpoint == "" || streamID == "" {
		return
	}
	body := map[string]any{"stream_id": streamID, "subject": subject}
	if add {
		body["verified"] = true
	}
	what := "removing"
	if add {
		what = "adding"
	}
	format := stringOf(subject["format"])
	status, parsed, err := r.call("POST", endpoint, body)
	r.subjectsMu.Lock()
	if err != nil {
		line := fmt.Sprintf("ssf: %s a subject (%s) on stream %s failed: %s", what, format, streamID, err.Error())
		r.subjects.Failed++
		r.subjects.LastError = line
		r.subjectsMu.Unlock()
		r.log.Error(line)
		return
	}
	if status >= 200 && status <= 299 {
		if add {
			r.subjects.Added++
		} else {
			r.subjects.Removed++
		}
		r.subjectsMu.Unlock()
		return
	}
	raw, _ := json.Marshal(parsed)
	text := string(raw)
	if len(text) > 300 {
		text = text[:300]
	}
	line := fmt.Sprintf("ssf: %s a subject (%s) on stream %s answered %d: %s", what, format, streamID, status, text)
	if status >= 400 && status < 500 {
		r.subjects.Refused++
	} else {
		r.subjects.Failed++
	}
	r.subjects.LastError = line
	r.subjectsMu.Unlock()
	if status == 403 {
		r.log.Warn(line)
		return
	}
	r.log.Error(line)
}

// On registers a handler for an event type. "*" sees every event.
func (r *SignalsReceiver) On(eventType string, handler HandlerFunc) *SignalsReceiver {
	r.mu.Lock()
	r.handlers[eventType] = append(r.handlers[eventType], handler)
	r.mu.Unlock()
	return r
}

func (r *SignalsReceiver) call(method, rawURL string, body any) (int, any, error) {
	headers := map[string]string{"accept": "application/json"}
	if r.headers != nil {
		for key, value := range r.headers() {
			headers[key] = value
		}
	}
	var payload *string
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, nil, failCause("ssf", err.Error(), err)
		}
		text := string(raw)
		payload = &text
		headers["content-type"] = "application/json"
	}
	answer, err := send(rawURL, method, headers, payload, r.tls, "ssf")
	if err != nil {
		return 0, nil, err
	}
	var parsed any
	if answer.Body != "" {
		if err := json.Unmarshal([]byte(answer.Body), &parsed); err != nil {
			parsed = answer.Body
		}
	}
	return answer.Status, parsed, nil
}

func (r *SignalsReceiver) discover() (map[string]any, error) {
	rawURL := r.Transmitter + "/.well-known/ssf-configuration"
	status, parsed, err := r.call("GET", rawURL, nil)
	if err != nil {
		return nil, err
	}
	config, _ := parsed.(map[string]any)
	if status != 200 || config == nil || stringOf(config["configuration_endpoint"]) == "" || stringOf(config["jwks_uri"]) == "" {
		return nil, fail("ssf", rawURL+" answered "+itoa(status)+" without a usable transmitter configuration")
	}
	if supported, ok := config["delivery_methods_supported"].([]any); ok {
		found := false
		for _, item := range supported {
			if item == pollMethod {
				found = true
				break
			}
		}
		if !found {
			return nil, fail("ssf", "the transmitter does not offer poll delivery (RFC 8936)")
		}
	}
	return config, nil
}

func (r *SignalsReceiver) jwks(force bool) ([]map[string]any, error) {
	r.mu.Lock()
	if !force && len(r.keys) > 0 && time.Since(r.keysAt) < time.Hour {
		keys := r.keys
		r.mu.Unlock()
		return keys, nil
	}
	uri := stringOf(r.config["jwks_uri"])
	r.mu.Unlock()
	status, parsed, err := r.call("GET", uri, nil)
	if err != nil {
		return nil, err
	}
	body, _ := parsed.(map[string]any)
	var keys []map[string]any
	if body != nil {
		if list, ok := body["keys"].([]any); ok {
			for _, item := range list {
				if key, ok := item.(map[string]any); ok {
					keys = append(keys, key)
				}
			}
		}
	}
	if status != 200 || keys == nil && (body == nil || body["keys"] == nil) {
		return nil, fail("ssf", "the transmitter's JWKS answered "+itoa(status))
	}
	if keys == nil {
		keys = []map[string]any{}
	}
	r.mu.Lock()
	r.keys = keys
	r.keysAt = time.Now()
	r.mu.Unlock()
	return keys, nil
}

func (r *SignalsReceiver) ensureStream() (map[string]any, error) {
	r.mu.Lock()
	endpoint := stringOf(r.config["configuration_endpoint"])
	r.mu.Unlock()
	status, parsed, err := r.call("GET", endpoint, nil)
	if err != nil {
		return nil, err
	}
	if status == 200 {
		var all []any
		switch value := parsed.(type) {
		case []any:
			all = value
		case map[string]any:
			if value != nil {
				all = []any{value}
			}
		}
		for _, item := range all {
			stream, ok := item.(map[string]any)
			if !ok || stringOf(stream["stream_id"]) == "" {
				continue
			}
			delivery, _ := stream["delivery"].(map[string]any)
			if stringOf(delivery["method"]) == pollMethod {
				return r.withRequestedEvents(stream, endpoint), nil
			}
		}
	} else if status != 404 {
		raw, _ := json.Marshal(parsed)
		text := string(raw)
		if len(text) > 300 {
			text = text[:300]
		}
		return nil, fail("ssf", "listing the streams at "+endpoint+" answered "+itoa(status)+": "+text)
	}
	body := map[string]any{"delivery": map[string]any{"method": pollMethod}, "events_requested": r.eventsRequested}
	if r.description != "" {
		body["description"] = r.description
	}
	status, parsed, err = r.call("POST", endpoint, body)
	if err != nil {
		return nil, err
	}
	stream, _ := parsed.(map[string]any)
	if (status != 200 && status != 201) || stream == nil || stringOf(stream["stream_id"]) == "" {
		raw, _ := json.Marshal(parsed)
		text := string(raw)
		if len(text) > 300 {
			text = text[:300]
		}
		return nil, fail("ssf", "creating a stream at "+endpoint+" answered "+itoa(status)+": "+text)
	}
	return stream, nil
}

// withRequestedEvents merges event types this receiver asks for onto a stream
// that was found rather than created. A transmitter that refuses leaves the
// stream as it was; the receiver still starts.
func (r *SignalsReceiver) withRequestedEvents(found map[string]any, endpoint string) map[string]any {
	requested := eventNames(found["events_requested"])
	if requested == nil {
		requested = eventNames(found["events_delivered"])
	}
	if requested == nil {
		return found
	}
	var missing []string
	for _, event := range r.eventsRequested {
		if !contains(requested, event) {
			missing = append(missing, event)
		}
	}
	if len(missing) == 0 {
		return found
	}
	streamID := stringOf(found["stream_id"])
	body := map[string]any{"stream_id": streamID, "events_requested": append(append([]string{}, requested...), missing...)}
	status, parsed, err := r.call("PATCH", endpoint, body)
	if err != nil {
		r.log.Error(fmt.Sprintf("ssf: adding %s to stream %s failed: %s", strings.Join(missing, ", "), streamID, err.Error()))
		return found
	}
	updated, _ := parsed.(map[string]any)
	if status == 200 && updated != nil && streamID == stringOf(updated["stream_id"]) {
		if _, ok := updated["delivery"]; !ok && found["delivery"] != nil {
			updated["delivery"] = found["delivery"]
		}
		return updated
	}
	raw, _ := json.Marshal(parsed)
	text := string(raw)
	if len(text) > 300 {
		text = text[:300]
	}
	r.log.Error(fmt.Sprintf("ssf: adding %s to stream %s answered %d: %s", strings.Join(missing, ", "), streamID, status, text))
	return found
}

func eventNames(value any) []string {
	list, ok := value.([]any)
	if !ok {
		return nil
	}
	out := []string{}
	for _, item := range list {
		if text, ok := item.(string); ok {
			out = append(out, text)
		}
	}
	return out
}

func streamCarries(stream map[string]any, name string) bool {
	list, ok := stream[name].([]any)
	if !ok {
		return false
	}
	return containsAny(list, policiesChangedEvent)
}

func containsAny(list []any, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

// Start discovers the transmitter and polls until Stop. A second Start while running does nothing.
func (r *SignalsReceiver) Start() error {
	r.mu.Lock()
	if r.running {
		r.mu.Unlock()
		return nil
	}
	r.mu.Unlock()
	config, err := r.discover()
	if err != nil {
		return err
	}
	r.mu.Lock()
	r.config = config
	r.mu.Unlock()
	if _, err := r.jwks(true); err != nil {
		return err
	}
	stream, err := r.ensureStream()
	if err != nil {
		return err
	}
	delivery, _ := stream["delivery"].(map[string]any)
	if stringOf(delivery["endpoint_url"]) == "" {
		return fail("ssf", "the stream has no poll endpoint_url")
	}
	r.mu.Lock()
	if r.running {
		r.stream = stream
		r.mu.Unlock()
		return nil
	}
	r.stream = stream
	if r.embedded != nil {
		state := pepStreamExcluded
		if streamStateRequested(stream) {
			state = pepStreamRequested
		}
		r.pepStream = &state
		r.embedded.setEventStream(state)
	}
	r.running = true
	r.stop = make(chan struct{})
	r.done = make(chan struct{})
	delivered, _ := stream["events_delivered"].([]any)
	application := ""
	if r.addSubjects && r.embedded != nil {
		application = r.embedded.application()
	}
	r.log.Info(fmt.Sprintf("ssf: polling stream %s at %s, delivering %d event type(s)", stringOf(stream["stream_id"]), stringOf(delivery["endpoint_url"]), len(delivered)))
	go r.loop()
	r.mu.Unlock()
	if application != "" {
		r.sendSubject(true, map[string]any{"format": "opaque", "id": application})
	}
	return nil
}

func streamStateRequested(stream map[string]any) bool {
	if _, ok := stream["events_delivered"].([]any); ok {
		return streamCarries(stream, "events_delivered")
	}
	if _, ok := stream["events_requested"].([]any); ok {
		return streamCarries(stream, "events_requested")
	}
	return true
}

// Stop waits until the background poll loop has finished, or 20 seconds.
func (r *SignalsReceiver) Stop() {
	if r.embedded != nil {
		r.embedded.setEventStream(pepStreamDown)
	}
	r.mu.Lock()
	r.running = false
	if r.stop != nil {
		select {
		case <-r.stop:
		default:
			close(r.stop)
		}
	}
	done := r.done
	r.mu.Unlock()
	if done == nil {
		return
	}
	select {
	case <-done:
	case <-time.After(20 * time.Second):
	}
}

func (r *SignalsReceiver) loop() {
	defer close(r.done)
	for {
		r.mu.Lock()
		running := r.running
		stop := r.stop
		r.mu.Unlock()
		if !running {
			return
		}
		delay := r.pollIntervalMs
		more, err := r.PollOnce()
		if err != nil {
			r.log.Warn(fmt.Sprintf("ssf: poll failed: %v", err))
			delay = r.pollIntervalMs * 4
			if delay > 60000 {
				delay = 60000
			}
		} else if more {
			delay = 0
		}
		timer := time.NewTimer(time.Duration(delay) * time.Millisecond)
		select {
		case <-stop:
			timer.Stop()
			return
		case <-timer.C:
		}
		r.mu.Lock()
		running = r.running
		r.mu.Unlock()
		if !running {
			return
		}
	}
}

// PollOnce fetches one batch. Overlapping calls share one in-flight result.
func (r *SignalsReceiver) PollOnce() (bool, error) {
	r.pollMu.Lock()
	if r.inflight != nil {
		current := r.inflight
		r.pollMu.Unlock()
		<-current.done
		return current.result, current.err
	}
	current := &flight{done: make(chan struct{})}
	r.inflight = current
	r.pollMu.Unlock()
	result, err := r.pollNow()
	if r.embedded != nil {
		if err != nil {
			r.embedded.setEventStream(pepStreamDown)
		} else if r.pepStream != nil {
			r.embedded.setEventStream(*r.pepStream)
		}
	}
	current.result = result
	current.err = err
	r.pollMu.Lock()
	if r.inflight == current {
		r.inflight = nil
	}
	r.pollMu.Unlock()
	close(current.done)
	return result, err
}

func (r *SignalsReceiver) pollNow() (bool, error) {
	r.mu.Lock()
	delivery, _ := r.stream["delivery"].(map[string]any)
	rawURL := stringOf(delivery["endpoint_url"])
	ack := append([]string{}, r.ack...)
	r.ack = nil
	setErrs := r.errs
	r.errs = map[string]map[string]string{}
	r.mu.Unlock()
	body := map[string]any{"maxEvents": r.maxEvents, "returnImmediately": true}
	if len(ack) > 0 {
		body["ack"] = ack
	}
	if len(setErrs) > 0 {
		body["setErrs"] = setErrs
	}
	status, parsed, err := r.call("POST", rawURL, body)
	if err != nil {
		r.restore(ack, setErrs)
		return false, err
	}
	if status != 200 {
		r.restore(ack, setErrs)
		raw, _ := json.Marshal(parsed)
		text := string(raw)
		if len(text) > 300 {
			text = text[:300]
		}
		return false, fail("ssf", "the poll answered "+itoa(status)+": "+text)
	}
	payload, _ := parsed.(map[string]any)
	sets, _ := payload["sets"].(map[string]any)
	for jti, token := range sets {
		text, _ := token.(string)
		if err := r.handle(jti, text); err != nil {
			description := err.Error()
			r.log.Warn("ssf: SET " + jti + " refused: " + description)
			code := "invalid_request"
			if asWs(err) != nil && asWs(err).Code == "signature" {
				code = "invalid_key"
			}
			r.mu.Lock()
			r.errs[jti] = map[string]string{"err": code, "description": description}
			r.mu.Unlock()
			continue
		}
		r.mu.Lock()
		r.ack = append(r.ack, jti)
		r.mu.Unlock()
	}
	more, _ := payload["moreAvailable"].(bool)
	return more, nil
}

func (r *SignalsReceiver) restore(ack []string, setErrs map[string]map[string]string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ack = append(ack, r.ack...)
	merged := map[string]map[string]string{}
	for key, value := range setErrs {
		merged[key] = value
	}
	for key, value := range r.errs {
		merged[key] = value
	}
	r.errs = merged
}

func (r *SignalsReceiver) handle(jti, token string) error {
	keys, err := r.jwks(false)
	if err != nil {
		return err
	}
	header, payload, err := VerifyCompactJWS(token, keys)
	if err != nil {
		message := err.Error()
		if strings.Contains(message, "publishes no") || strings.Contains(message, "does not verify") {
			keys, refreshErr := r.jwks(true)
			if refreshErr != nil {
				return err
			}
			header, payload, err = VerifyCompactJWS(token, keys)
		}
		if err != nil {
			return err
		}
	}
	if typ, ok := header["typ"]; ok && typ != nil && strings.ToLower(fmt.Sprint(typ)) != "secevent+jwt" {
		return fail("validation", "the SET's typ is "+fmt.Sprint(header["typ"]))
	}
	r.mu.Lock()
	issuer := stringOf(r.config["issuer"])
	stream := r.stream
	r.mu.Unlock()
	if stringOf(payload["iss"]) != issuer {
		return fail("validation", "the SET was issued by "+fmt.Sprint(payload["iss"])+", not "+issuer)
	}
	want := stream["aud"]
	var wantList []string
	switch value := want.(type) {
	case nil:
	case []any:
		for _, item := range value {
			wantList = append(wantList, fmt.Sprint(item))
		}
	case string:
		if value != "" {
			wantList = []string{value}
		}
	default:
		if value != nil && fmt.Sprint(value) != "" {
			wantList = []string{fmt.Sprint(value)}
		}
	}
	var audList []string
	switch value := payload["aud"].(type) {
	case nil:
	case []any:
		for _, item := range value {
			audList = append(audList, fmt.Sprint(item))
		}
	default:
		audList = []string{fmt.Sprint(value)}
	}
	if len(wantList) > 0 {
		hit := false
		for _, item := range audList {
			for _, wanted := range wantList {
				if item == wanted {
					hit = true
				}
			}
		}
		if !hit {
			return fail("validation", "the SET is for "+strings.Join(audList, ", ")+", not this stream")
		}
	}
	if payload["jti"] != nil && stringOf(payload["jti"]) != jti {
		return fail("validation", "the SET's jti is not the one it was delivered under")
	}
	events, ok := payload["events"].(map[string]any)
	if !ok || len(events) == 0 {
		return fail("validation", "the SET carries no events")
	}
	cutoff := revocationCutoff(payload["iat"], time.Now().UTC())
	for eventType, body := range events {
		var sub any
		if payload["sub_id"] != nil {
			sub = payload["sub_id"]
		} else if item, ok := body.(map[string]any); ok {
			sub = item["subject"]
		}
		subject := SubjectOf(sub, issuer)
		sessions := r.index.createdBy(r.sessionsFor(eventType, subject), cutoff)
		ends := contains(r.endOn, eventType) && len(sessions) > 0
		event := &SignalEvent{Type: eventType, Payload: body, Subject: subject, JTI: jti, Sessions: sessions, Ended: ends}
		if n, ok := payload["iat"].(float64); ok {
			event.Iat = &n
		}
		if txn, ok := payload["txn"].(string); ok {
			event.Txn = &txn
		}
		if ends {
			// The library's own removals come first, so a callback that
			// fails or panics cannot leave a session the event ended. Either
			// is logged, and the SET is still acknowledged.
			// Each is taken only if it is still a session created by the
			// cut-off, checked under the index lock as it is taken.
			ended := make([]string, 0, len(sessions))
			for _, localID := range sessions {
				if r.forgetCreatedBy(localID, cutoff) {
					ended = append(ended, localID)
				}
			}
			sessions = ended
			event.Sessions = ended
			event.Ended = len(ended) > 0
		}
		if ends && event.Ended {
			func() {
				defer func() {
					if recovered := recover(); recovered != nil {
						r.log.Error(fmt.Sprintf("ssf: onEndSessions panicked for %s (SET %s is still acknowledged): %v", eventType, jti, recovered))
					}
				}()
				if err := r.onEnd(sessions, event); err != nil {
					r.log.Error(fmt.Sprintf("ssf: onEndSessions threw for %s (SET %s is still acknowledged): %v", eventType, jti, err))
				}
			}()
		}
		r.mu.Lock()
		handlers := append([]HandlerFunc{}, r.handlers[eventType]...)
		handlers = append(handlers, r.handlers["*"]...)
		r.mu.Unlock()
		for _, handler := range handlers {
			func() {
				defer func() {
					if recovered := recover(); recovered != nil {
						r.log.Error(fmt.Sprintf("ssf: a handler for %s threw (SET %s is still acknowledged): %v", eventType, jti, recovered))
					}
				}()
				if err := handler(event); err != nil {
					r.log.Error(fmt.Sprintf("ssf: a handler for %s threw (SET %s is still acknowledged): %v", eventType, jti, err))
				}
			}()
		}
	}
	return nil
}

func (r *SignalsReceiver) sessionsFor(eventType string, subject map[string]string) []string {
	if eventType == Event["verification"] || eventType == Event["stream_updated"] {
		return nil
	}
	// Only CAEP session-revoked is about one provider session. Every other
	// event is about the person, and ends all of their sessions even when
	// the subject also names one; the session is used for those only when
	// the subject names nothing else.
	if subject["idp_session"] != "" && eventType == Event["session_revoked"] {
		return r.index.ByIdPSession(subject["idp_session"])
	}
	if subject["idp_session"] != "" && subject["person"] == "" && subject["email"] == "" {
		// An account-wide event that names only a provider session ends
		// every session of the people whose sessions are filed under it,
		// plus the provider session's own (those with no owner).
		persons, emails := r.index.ownersOfIdPSession(subject["idp_session"])
		seen := map[string]bool{}
		var out []string
		add := func(ids []string) {
			for _, id := range ids {
				if !seen[id] {
					seen[id] = true
					out = append(out, id)
				}
			}
		}
		for _, person := range persons {
			add(r.index.ByPerson(person))
		}
		for _, email := range emails {
			add(r.index.ByEmail(email))
		}
		add(r.index.ByIdPSession(subject["idp_session"]))
		return out
	}
	if subject["person"] != "" {
		return r.index.ByPerson(subject["person"])
	}
	if subject["email"] != "" {
		return r.index.ByEmail(subject["email"])
	}
	return nil
}

// revocationSkew is how long after an event's time a session may have been
// created and still be one the event ends.
const revocationSkew = 60 * time.Second

// revocationCutoff is the latest creation time of a session a SET ends: the
// earlier of its iat and its arrival, and a minute of skew. A sign-in after
// the event is not one it names.
func revocationCutoff(iat any, now time.Time) time.Time {
	cutoff := now.Add(revocationSkew)
	var at float64
	switch typed := iat.(type) {
	case float64:
		at = typed
	case int:
		at = float64(typed)
	case int64:
		at = float64(typed)
	}
	// The iat is used only when it is before the arrival, compared as a
	// number before any conversion, so an iat out of range cannot wrap.
	if at > 0 && at < float64(now.Unix()) {
		cutoff = time.Unix(int64(at), 0).UTC().Add(revocationSkew)
	}
	return cutoff
}

func contains(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

// Verify asks the transmitter to send a verification event.
func (r *SignalsReceiver) Verify(state string) error {
	r.mu.Lock()
	endpoint := ""
	if r.config != nil {
		endpoint = stringOf(r.config["verification_endpoint"])
	}
	streamID := stringOf(r.stream["stream_id"])
	r.mu.Unlock()
	if endpoint == "" {
		return fail("ssf", "the transmitter publishes no verification_endpoint")
	}
	body := map[string]any{"stream_id": streamID}
	if state != "" {
		body["state"] = state
	}
	status, _, err := r.call("POST", endpoint, body)
	if err != nil {
		return err
	}
	if status != 200 && status != 204 {
		return fail("ssf", "verification answered "+itoa(status))
	}
	return nil
}
