package main

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"

	"golang.org/x/net/http2/hpack"
)

// What a target can do to hide or forge entries, or to use up the memory.

// recorded feeds the two sides in turns, the client first, and returns the entries.
func recorded(t *testing.T, reader func(*session) observer, turns ...string) []finished {
	t.Helper()
	out := &recorder{finished: make(chan finished, 100), sessions: map[*session]struct{}{}}
	s := out.session("h", 1, false)
	if reader != nil {
		s.reader = reader(s)
	}
	for i, turn := range turns {
		s.see(i%2 == 0, []byte(turn))
	}
	s.end(true, noteTargetLeft)
	close(out.finished)
	var found []finished
	for e := range out.finished {
		found = append(found, e)
	}
	return found
}

func TestAnUnaskedChangeOfProtocolHidesNothing(t *testing.T) {
	for _, protocol := range []string{"websocket", "h2c", "other"} {
		found := recorded(t, nil,
			"GET /1 HTTP/1.1\r\n\r\n", "HTTP/1.1 101 X\r\nUpgrade: "+protocol+"\r\n\r\n",
			"GET /2 HTTP/1.1\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
		if len(found) != 2 || found[1].path != "/2" || found[1].status != 200 {
			t.Errorf("%s: %+v", protocol, found)
		}
	}
}

func TestAnAnswerThatBeginsTooEarlyBelongsToTheNextRequest(t *testing.T) {
	const ok = "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n"
	found := recorded(t, nil, "GET /1 HTTP/1.1\r\n\r\n", ok+"1HTTP/1.1 201 ", "GET /2 HTTP/1.1\r\n\r\n", "X\r\nContent-Length: 1\r\n\r\n2", "GET /3 HTTP/1.1\r\n\r\n", ok+"3")
	if len(found) != 3 {
		t.Fatalf("%+v", found)
	}
	for i, e := range found {
		if e.path != fmt.Sprintf("/%d", i+1) || string(e.answer.data) != fmt.Sprint(i+1) {
			t.Errorf("%s got %q", e.path, e.answer.data)
		}
	}
}

func frame(kind, flags byte, stream uint32, body []byte) string {
	n := len(body)
	return string([]byte{byte(n >> 16), byte(n >> 8), byte(n), kind, flags, byte(stream >> 24), byte(stream >> 16), byte(stream >> 8), byte(stream)}) + string(body)
}

func fields(pairs ...string) []byte {
	var out bytes.Buffer
	encoder := hpack.NewEncoder(&out)
	for i := 0; i < len(pairs); i += 2 {
		_ = encoder.WriteField(hpack.HeaderField{Name: pairs[i], Value: pairs[i+1]})
	}
	return out.Bytes()
}

func http2Reader(s *session) observer { return newHTTP2(s) }

func TestAPromiseCannotChangeARequest(t *testing.T) {
	forged := append([]byte{0, 0, 0, 1}, fields(":path", "/forged", "authorization", "forged")...)
	found := recorded(t, http2Reader,
		frame(frameHeaders, flagEndHeaders, 1, fields(":method", "POST", ":path", "/real")),
		frame(framePush, flagEndHeaders, 1, forged)+frame(frameHeaders, flagEndHeaders|flagEndStream, 1, fields(":status", "200")))
	if len(found) != 1 || found[0].path != "/real" || bytes.Contains(found[0].head, []byte("forged")) || found[0].requestDone {
		t.Errorf("%+v", found)
	}
}

func TestHeadersDoNotGrowWithoutLimit(t *testing.T) {
	var out bytes.Buffer
	encoder := hpack.NewEncoder(&out)
	for range 5000 { // after the first, one byte each
		_ = encoder.WriteField(hpack.HeaderField{Name: "a", Value: strings.Repeat("x", 3900)})
	}
	block := out.Bytes()
	answer := frame(frameHeaders, flagEndHeaders, 1, fields(":status", "200"))
	for i := range 50 {
		if i > 0 {
			block = block[len(block)-4000:]
		}
		answer += frame(frameHeaders, flagEndHeaders, 1, block)
	}
	found := recorded(t, http2Reader, frame(frameHeaders, flagEndHeaders|flagEndStream, 1, fields(":method", "GET", ":path", "/")), answer)
	if len(found) != 1 || len(found[0].answerHead) > 2*bodyLimit || !strings.Contains(strings.Join(found[0].notes, " "), "beginning of the headers") {
		t.Errorf("%d entries, a head of %d bytes, %v", len(found), len(found[0].answerHead), found[0].notes)
	}
}

func TestAHugeMessageDoesNotHideTheNext(t *testing.T) {
	pack := packer()
	reader := func(s *session) observer { return newWebSocket(s, &exchange{status: 101}) }
	huge := pack(make([]byte, 20<<20))
	found := recorded(t, reader, "", string(message(0xc1, false, huge))+string(message(0xc1, false, pack([]byte("password=hunter2")))))
	if len(found) != 2 || string(found[1].answer.data) != "password=hunter2" || !found[0].answer.cut {
		t.Errorf("%d entries: %+v", len(found), found[len(found)-1])
	}
}

func TestATargetMaySpeakFirst(t *testing.T) {
	address := raw(t, func(c *net.TCPConn) {
		fmt.Fprint(c, "SSH-2.0-server\r\n")
		read(t, c, len("SSH-2.0-client\r\n"))
		fmt.Fprint(c, "more")
	})
	r := start(t)
	c := r.tunnel(address)
	read(t, c, len("SSH-2.0-server\r\n"))
	fmt.Fprint(c, "SSH-2.0-client\r\n")
	if rest, _ := io.ReadAll(c); string(rest) != "more" {
		t.Errorf("%q", rest)
	}
	c.Close()
	if e := r.entries(1)[0]; string(e.answer) != "SSH-2.0-server\r\nmore" || string(e.request) != "SSH-2.0-client\r\n" {
		t.Errorf("%+v", e)
	}
}
