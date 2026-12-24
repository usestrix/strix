package main

import (
	"bytes"
	"cmp"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	framing2 "golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

const (
	// moreTime is how long an answer nobody asked for is waited for.
	moreTime = time.Second
	// maxExchanges is how many exchanges of one request are recorded. A target can send
	// answers nobody asked for without end.
	maxExchanges = 20
)

// Signs of a request that may reach the target as two: an encoded line break, another
// request in the body, or a header that decides where a request ends.
var maySplit = regexp.MustCompile(`(?ims)%(?:25)*(?:0|u000)[ad]|%(?:25)*e5%(?:25)*98%(?:25)*8[ad]` +
	`|\sHTTP/\d.*\sHTTP/\d|transfer.?encoding|^(?:upgrade|expect|connection)[ \t]*:`)

// outcome is what became of a request. Without a response, Error says why none came.
type outcome struct {
	ID        int64  `json:"id"`
	Error     string `json:"error,omitempty"`
	Note      string `json:"note,omitempty"`
	ElapsedMS int64  `json:"elapsed_ms"`
	Response  []byte `json:"response,omitempty"`
}

// sendCommand is "amberowl-proxy send": it reads a request from stdin, sends exactly these
// bytes, records the exchange and prints the outcome as JSON.
func sendCommand(args []string) error {
	flags := flag.NewFlagSet("send", flag.ExitOnError)
	history := flags.String("history", "", "SQLite file for the recorded traffic")
	target := flags.String("target", "", "host:port to send to")
	isTLS := flags.Bool("tls", false, "speak TLS with the target")
	own := flags.Int("own-port", 48080, "port of the proxy, which is no target")
	upstream := flags.String("upstream", "", "host:port of an HTTP proxy that is the way out")
	limit := flags.Duration("limit", 30*time.Second, "how long to wait for the answer")
	_ = flags.Parse(args)
	host, port, err := splitAddress(*target, 0)
	if err != nil || port == 0 || *history == "" {
		return errors.Join(errors.New("send needs -history FILE and -target HOST:PORT"), err)
	}
	request, err := io.ReadAll(os.Stdin)
	if err != nil {
		return err
	}
	if len(request) == 0 {
		return errors.New("there is no request on stdin")
	}
	p := newProxy(nil, newCollector(), *own)
	p.upstream = *upstream
	db, err := openHistory(*history) // before anything is sent, which must not happen in vain
	if err != nil {
		return fmt.Errorf("nothing was sent, the history cannot be opened: %w", err)
	}
	defer db.Close()
	exchanges, left, elapsed := p.send(host, port, *isTLS, request, *limit)
	found, err := keep(db, exchanges, left)
	if err != nil {
		return err
	}
	found.ElapsedMS = elapsed.Milliseconds()
	return json.NewEncoder(os.Stdout).Encode(found)
}

// newCollector is a recorder that keeps the finished exchanges in memory.
func newCollector() *recorder {
	return &recorder{finished: make(chan finished), sessions: map[*session]struct{}{}}
}

// keep stores the exchanges. The first one is the outcome, the others are named in its note,
// with the number of those that were left out.
func keep(db querier, exchanges []finished, left int) (outcome, error) {
	var found outcome
	var more []string
	for i, e := range exchanges {
		row := e.safeRow()
		row[columnSource] = "replay"
		id, err := insertRow(db, row)
		if err != nil {
			return outcome{}, fmt.Errorf("the request was sent, but could not be recorded: %w", err)
		}
		if i > 0 {
			more = append(more, fmt.Sprint(id))
			continue
		}
		found.ID = id
		problem, _ := row[columnError].(string)
		if response, ok := row[columnResponse].([]byte); ok {
			found.Response, found.Note = response, problem
		} else {
			found.Error = cmp.Or(problem, "the target gave no answer")
		}
	}
	if len(more) > 0 {
		note := "more than one exchange happened on this connection, see the history entries " + strings.Join(more, ", ")
		if left > 0 {
			note += fmt.Sprintf("; %d more were not recorded", left)
		}
		found.Note = strings.TrimPrefix(found.Note+"; "+note, "; ")
	}
	return found, nil
}

// send sends the request as it is and returns what happened, the exchange itself first, and
// how many exchanges were left out. The time ends with the answer.
func (p *proxy) send(host string, port int, isTLS bool, request []byte, limit time.Duration) (exchanges []finished, left int, elapsed time.Duration) {
	var collecting sync.WaitGroup
	collecting.Go(func() {
		for e := range p.out.finished {
			if len(exchanges) < maxExchanges {
				exchanges = append(exchanges, e)
			} else {
				left++
			}
		}
	})
	var notes []string
	elapsed = p.exchange(host, port, isTLS, request, limit, func(note string) { notes = append(notes, note) })
	close(p.out.finished)
	collecting.Wait()
	if len(exchanges) > 0 {
		exchanges[0].notes = append(exchanges[0].notes, notes...)
	}
	return exchanges, left, elapsed
}

// exchange calls differs with everything that did not reach the target as it is written.
func (p *proxy) exchange(host string, port int, isTLS bool, request []byte, limit time.Duration, differs func(string)) time.Duration {
	begun := time.Now()
	conn, protocol, err := p.open(host, port, isTLS, wantsHTTP2(request))
	if err != nil {
		p.failed(host, port, isTLS, request, err)
		return time.Since(begun)
	}
	defer conn.Close()
	s := p.out.session(host, port, isTLS)
	begun = time.Now()
	// Closing ends everything that waits, also a write to a target that does not read.
	end := time.AfterFunc(limit, func() { conn.Close() })
	defer end.Stop()
	if protocol == "h2" {
		next := newHTTP2(s)
		next.client.skip, next.noPush = len(preface), true
		s.reader = next
		err = sendHTTP2(&watched{conn, s}, request, isTLS, differs)
		elapsed := time.Since(begun)
		s.end(err == nil, reasonOf(err, limit, elapsed))
		return elapsed
	}
	if wantsHTTP2(request) {
		line, rest, _ := bytes.Cut(request, []byte("\n"))
		request = slices.Concat(line[:bytes.LastIndexByte(line, ' ')], []byte(" HTTP/1.1\r\n"), rest)
		differs("the target does not speak HTTP/2, so the request was sent as HTTP/1.1")
	}
	s.see(true, request)
	written := make(chan int, 1)
	go func() { // the target may answer before it has read everything
		n, _ := conn.Write(request)
		written <- n
	}()
	defer func() {
		conn.Close()
		if n := <-written; n < len(request) {
			differs(fmt.Sprintf("the target took only the first %d of the %d bytes of the request", n, len(request)))
		}
	}()
	surplus, err := readAnswers(&watched{conn, s}, s)
	elapsed := time.Since(begun)
	if err == nil && (surplus || maySplit.Match(request)) && end.Reset(moreTime) {
		_, _ = io.Copy(io.Discard, &watched{conn, s})
		s.end(false, "")
		return elapsed
	}
	s.end(errors.Is(err, io.EOF) && elapsed < limit, reasonOf(err, limit, elapsed))
	return elapsed
}

func reasonOf(err error, limit, elapsed time.Duration) string {
	switch {
	case err != nil && elapsed >= limit:
		return fmt.Sprintf("no complete answer within %s; the request may have reached the target", limit)
	case err == nil, errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return noteTargetLeft
	}
	return err.Error()
}

// open connects as a client would that sends this request.
func (p *proxy) open(host string, port int, isTLS, two bool) (halfCloser, string, error) {
	target, err := p.dial(host, port)
	if err != nil {
		return nil, "", err
	}
	if !isTLS {
		return target, map[bool]string{true: "h2"}[two], nil
	}
	hello := &tls.ClientHelloInfo{SupportedProtos: []string{"http/1.1"}}
	if two {
		hello.SupportedProtos = []string{"h2", "http/1.1"}
	}
	if net.ParseIP(host) == nil {
		hello.ServerName = host
	}
	return p.secure(target, p.address(target, host, port), hello)
}

// watched shows a session what is written to and read from a target.
type watched struct {
	halfCloser
	s *session
}

func (w *watched) Read(b []byte) (int, error) {
	n, err := w.halfCloser.Read(b)
	if n > 0 {
		w.s.see(false, b[:n])
	}
	return n, err
}

func (w *watched) Write(b []byte) (int, error) {
	w.s.see(true, b)
	return w.halfCloser.Write(b)
}

// readAnswers reads until every request has an answer. It ends with io.EOF when the target
// closes the connection, which can be the end of an answer. Bytes after the last complete
// request are surplus.
func readAnswers(from io.Reader, s *session) (surplus bool, err error) {
	buffer := make([]byte, 32<<10)
	for {
		done, surplus := s.satisfied()
		if done {
			return surplus, nil
		}
		if _, err := from.Read(buffer); err != nil {
			return false, err
		}
	}
}

// satisfied reports whether nothing more has to come: also when the target has answered a
// request that is not complete.
func (s *session) satisfied() (done, surplus bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, ok := s.reader.(*http1)
	if s.over || s.switched || !ok || h.answers == 0 {
		return s.over || s.switched, false
	}
	surplus = len(h.waiting) == 1 && h.waiting[0] == h.sending && !h.requestHead
	return surplus || len(h.waiting) == 0, surplus
}

// --- HTTP/2 ---

func wantsHTTP2(request []byte) bool {
	line, _, _ := bytes.Cut(request, []byte("\n"))
	line = bytes.TrimRight(line, "\r")
	return bytes.HasSuffix(line, []byte(" HTTP/2")) || bytes.HasSuffix(line, []byte(" HTTP/2.0"))
}

// requestFieldsOf turns a request written like HTTP/1 into the fields of HTTP/2. Headers that
// HTTP/2 forbids stay in: whoever writes them wants to know what the target does with them.
func requestFieldsOf(head []byte, scheme string, differs func(string)) []hpack.HeaderField {
	method, path := requestLine(head)
	authority := ""
	var others []hpack.HeaderField
	for i, line := range strings.Split(string(head), "\n") {
		name, value, ok := strings.Cut(strings.TrimRight(line, "\r"), ":")
		name = strings.ToLower(strings.TrimSpace(name))
		if i == 0 {
			continue
		}
		if !ok {
			if strings.TrimSpace(line) != "" {
				differs(fmt.Sprintf("HTTP/2 cannot carry the line %.80q, so it was not sent", strings.TrimRight(line, "\r")))
			}
			continue
		}
		value = strings.Trim(value, " \t")
		if name == "host" && authority == "" {
			authority = value
			continue
		}
		others = append(others, hpack.HeaderField{Name: name, Value: value})
	}
	return append([]hpack.HeaderField{
		{Name: ":method", Value: method}, {Name: ":scheme", Value: scheme},
		{Name: ":authority", Value: authority}, {Name: ":path", Value: path},
	}, others...)
}

// sendHTTP2 sends the request as the only stream of a connection and reads its answer.
func sendHTTP2(conn io.ReadWriter, request []byte, isTLS bool, differs func(string)) error {
	const stream, window = 1, 1 << 30
	head, body := request, []byte(nil)
	if end := headEnd(request, 0); end >= 0 {
		head, body = request[:end], request[end:]
	}
	scheme := "http"
	if isTLS {
		scheme = "https"
	}
	var block bytes.Buffer
	encoder := hpack.NewEncoder(&block)
	for _, field := range requestFieldsOf(head, scheme, differs) {
		if err := encoder.WriteField(field); err != nil {
			return err
		}
	}
	if _, err := io.WriteString(conn, preface); err != nil {
		return err
	}
	framer := framing2.NewFramer(conn, conn)
	framer.SetMaxReadFrameSize(1<<24 - 1)
	if err := errors.Join(
		framer.WriteSettings(framing2.Setting{ID: framing2.SettingEnablePush, Val: 0}, framing2.Setting{ID: framing2.SettingInitialWindowSize, Val: window}),
		framer.WriteWindowUpdate(0, window),
	); err != nil {
		return err
	}
	size := 16384
	part := block.Next(size)
	err := framer.WriteHeaders(framing2.HeadersFrameParam{StreamID: stream, BlockFragment: part, EndStream: len(body) == 0, EndHeaders: block.Len() == 0})
	for err == nil && block.Len() > 0 {
		part = block.Next(size)
		err = framer.WriteContinuation(stream, block.Len() == 0, part)
	}
	if err != nil {
		return err
	}
	// What the target lets us send: on the connection, on the stream, and for new streams.
	all, one, initial := int64(65535), int64(65535), int64(65535)
	whole := len(body)
	defer func() {
		if len(body) > 0 {
			differs(fmt.Sprintf("only the first %d of the %d bytes of the body were sent", whole-len(body), whole))
		}
	}()
	ends, stopped := false, false // whether the header fields of the answer are the end of it, and whether the target takes no more
	for {
		for !stopped && len(body) > 0 && all > 0 && one > 0 {
			n := int(min(int64(len(body)), all, one, int64(size)))
			if err := framer.WriteData(stream, n == len(body), body[:n]); err != nil {
				stopped = true // the answer may be there already
				break
			}
			body, all, one = body[n:], all-int64(n), one-int64(n)
		}
		frame, err := framer.ReadFrame()
		if err != nil {
			return err
		}
		switch f := frame.(type) {
		case *framing2.SettingsFrame:
			if f.IsAck() {
				continue
			}
			if v, ok := f.Value(framing2.SettingInitialWindowSize); ok {
				one, initial = one+int64(v)-initial, int64(v)
			}
			if v, ok := f.Value(framing2.SettingMaxFrameSize); ok && v >= 1<<14 && v < 1<<24 {
				size = int(v)
			}
			err = framer.WriteSettingsAck()
		case *framing2.PingFrame:
			if !f.IsAck() {
				err = framer.WritePing(true, f.Data)
			}
		case *framing2.WindowUpdateFrame:
			if f.StreamID == 0 {
				all += int64(f.Increment)
			} else {
				one += int64(f.Increment)
			}
		case *framing2.RSTStreamFrame:
			return fmt.Errorf("the target ended the request with the HTTP/2 error %s", f.ErrCode)
		case *framing2.GoAwayFrame:
			if f.ErrCode != framing2.ErrCodeNo || f.LastStreamID < stream {
				return fmt.Errorf("the target ended the connection with the HTTP/2 error %s", f.ErrCode)
			}
		}
		if err != nil {
			return err
		}
		header := frame.Header()
		if header.StreamID != stream {
			continue
		}
		complete := false
		switch header.Type {
		case framing2.FrameData:
			complete = header.Flags.Has(framing2.FlagDataEndStream)
		case framing2.FrameHeaders:
			ends = header.Flags.Has(framing2.FlagHeadersEndStream)
			complete = ends && header.Flags.Has(framing2.FlagHeadersEndHeaders)
		case framing2.FrameContinuation:
			complete = ends && header.Flags.Has(framing2.FlagContinuationEndHeaders)
		}
		if complete {
			return nil
		}
	}
}
