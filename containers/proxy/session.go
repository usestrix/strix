package main

import (
	"bytes"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"
	"time"
)

// kept is the recorded beginning of something that may be endless.
type kept struct {
	data []byte
	cut  bool
}

func (k *kept) add(p []byte) {
	room := bodyLimit - len(k.data)
	if len(p) > room {
		p, k.cut = p[:room], true
	}
	k.data = append(k.data, p...)
}

// exchange is one request and its answer, while they pass.
type exchange struct {
	protocol, method, path string

	created, requestEnd time.Time
	head                []byte // of the request
	request             kept   // its body, exactly as sent
	requestDone         bool
	expects             bool // the client waits for "100 Continue" before it sends the body

	answerStart, answerEnd time.Time
	status                 int
	answerHead             []byte
	trailer                []byte
	answer                 kept // the body without the framing of chunks
	answerDone             bool

	encoding string
	notes    []string
}

// observer reads a copy of what passes in one connection.
type observer interface {
	fromClient(p []byte, now time.Time)
	fromTarget(p []byte, now time.Time)
	// closed is called once, with the reason why unfinished exchanges are unfinished.
	closed(targetEnded bool, reason string, now time.Time)
}

// session records one connection to a target. It only reads: whatever happens here,
// the bytes pass unchanged.
type session struct {
	host  string
	port  int
	isTLS bool
	out   *recorder

	mu     sync.Mutex
	reader observer
	over   bool
	// Whether the target has said anything, and whether both sides left HTTP/1.
	spoke, switched bool
	answered        chan struct{} // gets a value when the target has said something
}

// state says whether every request has its answer.
func (s *session) state() (idle, switched bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, ok := s.reader.(*http1)
	return s.over || ok && len(h.waiting) == 0 && h.sending == nil, s.switched
}

func (s *session) hasAnswered() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.spoke
}

func (s *session) see(fromClient bool, p []byte) {
	s.guarded(func(now time.Time) {
		if fromClient {
			s.reader.fromClient(p, now)
		} else {
			s.spoke = true
			s.reader.fromTarget(p, now)
		}
	})
	if !fromClient {
		select {
		case s.answered <- struct{}{}:
		default:
		}
	}
}

func (s *session) end(targetEnded bool, reason string) {
	s.guarded(func(now time.Time) {
		s.over = true
		s.reader.closed(targetEnded, reason, now)
	})
	s.out.forget(s)
}

// guarded keeps an error in reading the copy away from the traffic.
func (s *session) guarded(read func(time.Time)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.over {
		return
	}
	defer func() {
		if problem := recover(); problem != nil {
			log.Printf("Could not read a connection to %s: %v", s.host, problem)
			s.over = true
			const reason = "the rest of this connection could not be read"
			s.finish(&exchange{protocol: "http1", created: time.Now(), notes: []string{reason}})
			defer func() { _ = recover() }()
			s.reader.closed(false, reason, time.Now())
		}
	}()
	read(time.Now())
}

func (s *session) finish(e *exchange) { s.out.finished <- finished{s.host, s.port, s.isTLS, e} }

// sealed is a connection that could not be opened. Only that it was there is recorded.
type sealed struct {
	s *session
	e *exchange
}

func (*sealed) fromClient([]byte, time.Time) {}
func (*sealed) fromTarget([]byte, time.Time) {}
func (c *sealed) closed(bool, string, time.Time) {
	c.s.finish(c.e)
}

// --- HTTP/1 ---

const (
	noteClientLeft = "the client left before the exchange ended"
	noteTargetLeft = "the target closed the connection before the exchange ended"
	noteStopped    = "the proxy stopped before the exchange ended"
)

var prefaceHead = []byte("PRI * HTTP/2.0\r\n\r\n")

type http1 struct {
	s *session

	sending     *exchange // the request that is not complete
	requestHead bool      // whether its head is complete
	requestBody framing

	waiting []*exchange // without a complete answer, oldest first

	answering  *exchange
	partHead   []byte
	answerHead bool
	answerBody framing

	answers int // complete ones

	early []byte // what the target sent before the client said anything
	begun bool
}

func (h *http1) fromClient(p []byte, now time.Time) {
	if !h.begun {
		h.begun = true
		if early := h.early; early != nil {
			h.early = nil
			defer func() { h.s.reader.fromTarget(early, now) }()
		}
	}
	for len(p) > 0 {
		if h.sending == nil {
			if p[0] == '\r' || p[0] == '\n' {
				p = p[1:]
				continue
			}
			h.sending = &exchange{protocol: "http1", created: now}
			if begun := h.answering; begun != nil && len(h.waiting) == 0 {
				// The answer began before the request. The client takes it for the answer to this one.
				*h.sending = *begun
				e := h.sending
				e.created, e.requestDone, e.requestEnd = now, false, time.Time{}
				e.notes = []string{"the answer began before the request"}
				h.answering = e
			}
			h.requestHead = false
			h.waiting = append(h.waiting, h.sending)
		}
		e := h.sending
		if h.requestHead {
			n := h.requestBody.take(p, func([]byte) {})
			e.request.add(p[:n])
			p = p[n:]
			if h.requestBody.done {
				h.requestEnded(now)
			}
			continue
		}
		before := len(e.head)
		e.head = append(e.head, p...)
		end := headEnd(e.head, before)
		if end < 0 {
			if len(e.head) <= headLimit {
				return
			}
			end = len(e.head) // no head of any use is this long
			h.requestBody = framing{kind: untilClose}
			e.notes = append(e.notes, "the head of the request did not end")
		} else {
			h.requestBody = requestFraming(e.head[:end])
		}
		p = p[end-before:]
		e.head = e.head[:end:end]
		h.requestHead = true
		if bytes.Equal(e.head, prefaceHead) {
			h.remove(e)
			next := newHTTP2(h.s)
			next.client.skip = len(preface) - len(prefaceHead)
			h.s.reader = next
			next.fromClient(p, now)
			return
		}
		e.method, e.path = requestLine(e.head)
		e.expects = hasToken(values(e.head, "expect"), "100-continue")
		if h.requestBody.done {
			h.requestEnded(now)
		}
	}
}

func (h *http1) requestEnded(now time.Time) {
	e := h.sending
	h.sending = nil
	e.requestDone, e.requestEnd = true, now
	h.finishIfDone(e)
}

func (h *http1) fromTarget(p []byte, now time.Time) {
	if !h.begun {
		// An HTTP/2 target may speak first; only the client's bytes say which it is.
		if len(h.early) < headLimit {
			h.early = append(h.early, p...)
		}
		return
	}
	for len(p) > 0 {
		if h.answering == nil {
			if h.answers > 0 && (p[0] == '\r' || p[0] == '\n') {
				p = p[1:] // some servers send an empty line after a body
				continue
			}
			if len(h.waiting) > 0 {
				h.answering = h.waiting[0]
			} else {
				// The target saw one more request than was read here, as after request smuggling.
				h.answering = &exchange{protocol: "http1", created: now, requestDone: true, requestEnd: now, notes: []string{"the target sent this answer without a request of its own"}}
			}
			h.answerHead, h.partHead = false, nil
			h.answering.answerStart = now
		}
		e := h.answering
		if h.answerHead {
			n := h.answerBody.take(p, e.answer.add)
			p = p[n:]
			if h.answerBody.done {
				h.answerEnded(now)
			}
			continue
		}
		before := len(h.partHead)
		h.partHead = append(h.partHead, p...)
		if !startsLikeHTTP(h.partHead) {
			e.notes = append(e.notes, "the answer is not HTTP")
			e.answer.add(h.partHead)
			h.answerHead, h.answerBody = true, framing{kind: untilClose}
			return
		}
		end := headEnd(h.partHead, before)
		if end < 0 {
			if len(h.partHead) <= headLimit {
				return
			}
			end = len(h.partHead)
			e.notes = append(e.notes, "the head of the answer did not end")
		}
		p = p[end-before:]
		head := h.partHead[:end:end]
		h.partHead = nil
		status := statusOf(head)
		if status >= 100 && status < 200 && status != 101 {
			e.expects = e.expects && status != 100
			h.answering = nil // the real answer still comes
			continue
		}
		e.status, e.answerHead = status, head
		e.encoding = strings.Join(values(head, "content-encoding"), ",")
		// Without having been asked, the client goes on with HTTP/1, whatever the target says.
		if status == 101 && len(values(e.head, "upgrade")) > 0 {
			h.switched(e, p, now)
			return
		}
		h.answerHead, h.answerBody = true, responseFraming(head, status, e.method)
		if h.answerBody.done {
			h.answerEnded(now)
		}
	}
}

func (h *http1) answerEnded(now time.Time) {
	e := h.answering
	h.answering = nil
	h.answers++
	e.answerDone, e.answerEnd = true, now
	e.trailer = h.answerBody.trailer
	h.remove(e)
	if e == h.sending && e.expects && len(e.request.data) == 0 {
		// Refused before the body was sent: what comes next is a new request.
		h.requestEnded(e.answerStart)
		return
	}
	h.finishIfDone(e)
}

func (h *http1) finishIfDone(e *exchange) {
	if e.requestDone && e.answerDone {
		h.s.finish(e)
	}
}

func (h *http1) remove(gone *exchange) {
	for i, e := range h.waiting {
		if e == gone {
			h.waiting = append(h.waiting[:i:i], h.waiting[i+1:]...)
			return
		}
	}
}

// switched hands the connection to the reader of the protocol that both sides agreed on.
func (h *http1) switched(e *exchange, rest []byte, now time.Time) {
	h.remove(e)
	h.s.switched = true
	e.requestDone, e.answerDone, e.answerEnd = true, true, now
	both := func(protocol string) bool {
		return hasToken(values(e.head, "upgrade"), protocol) && hasToken(values(e.answerHead, "upgrade"), protocol)
	}
	switch {
	case both("websocket"):
		h.s.finish(e)
		h.s.reader = newWebSocket(h.s, e)
	case both("h2c"):
		// The answer to this request comes as the first stream of HTTP/2.
		e.answerDone, e.status, e.answerHead, e.encoding = false, 0, nil, ""
		next := newHTTP2(h.s)
		next.client.skip = len(preface)
		next.streams[1] = e
		h.s.reader = next
	default:
		h.s.finish(e)
		other := &exchange{protocol: "http1", method: e.method, path: e.path, created: now, requestDone: true, requestEnd: now, answerStart: now, status: e.status, notes: []string{"what followed the change of protocol"}}
		h.s.reader = &http1{s: h.s, begun: true, waiting: []*exchange{other},
			sending: other, requestHead: true, requestBody: framing{kind: untilClose},
			answering: other, answerHead: true, answerBody: framing{kind: untilClose}}
	}
	if len(rest) > 0 {
		h.s.reader.fromTarget(rest, now)
	}
}

func (h *http1) closed(targetEnded bool, reason string, now time.Time) {
	if len(h.early) > 0 {
		h.begun = true
		h.fromTarget(h.early, now)
	}
	unfinished := h.waiting
	if h.answering != nil && len(unfinished) == 0 {
		unfinished = []*exchange{h.answering}
	}
	for _, e := range unfinished {
		complete := e == h.answering && h.answerHead && h.answerBody.kind == untilClose && targetEnded
		if e == h.answering {
			e.answerEnd = now
			if !h.answerHead && len(h.partHead) > 0 {
				e.answerHead, e.status = h.partHead, statusOf(h.partHead)
			}
		}
		if !complete || !e.requestDone {
			e.notes = append(e.notes, reason)
		}
		h.s.finish(e)
	}
	h.waiting = nil
	if e := h.sending; e != nil && e.answerDone { // answered before the request was complete
		e.notes = append(e.notes, reason)
		h.s.finish(e)
	}
}

// requestLine takes the method and the path with its query from the first line.
func requestLine(head []byte) (method, path string) {
	line, _, _ := strings.Cut(string(head), "\n")
	line = strings.TrimRight(line, "\r")
	method, path, _ = strings.Cut(line, " ")
	if i := strings.LastIndex(path, " HTTP/"); i >= 0 {
		path = path[:i]
	}
	return method, path
}

func startsLikeHTTP(head []byte) bool {
	const start = "HTTP/"
	n := min(len(head), len(start))
	return string(head[:n]) == start[:n]
}

func statusOf(head []byte) int {
	line, _, _ := strings.Cut(string(head), "\n")
	if parts := strings.Fields(line); len(parts) > 1 {
		if n, err := strconv.Atoi(parts[1]); err == nil && n > 0 && n < 1<<31 {
			return n
		}
	}
	return 0
}

func cutNote(what string) string {
	return fmt.Sprintf("only the first %d bytes of the %s were recorded", bodyLimit, what)
}
