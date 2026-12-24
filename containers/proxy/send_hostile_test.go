package main

import (
	"bytes"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	framing2 "golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// frameTarget is a target that speaks HTTP/2 without TLS, frame by frame.
func frameTarget(t *testing.T, talk func(*net.TCPConn, *framing2.Framer, func(...string) []byte)) string {
	return raw(t, func(c *net.TCPConn) {
		_, _ = io.ReadFull(c, make([]byte, len(preface)))
		framer := framing2.NewFramer(c, c)
		framer.AllowIllegalWrites = true
		var block bytes.Buffer
		encoder := hpack.NewEncoder(&block)
		_ = framer.WriteSettings()
		talk(c, framer, func(fields ...string) []byte {
			block.Reset()
			for i := 0; i < len(fields); i += 2 {
				_ = encoder.WriteField(hpack.HeaderField{Name: fields[i], Value: fields[i+1]})
			}
			return bytes.Clone(block.Bytes())
		})
	})
}

const two = " / HTTP/2\r\nhost: a\r\n\r\n"

func TestAPushedAnswerIsNotTheAnswer(t *testing.T) {
	target := frameTarget(t, func(c *net.TCPConn, f *framing2.Framer, block func(...string) []byte) {
		_ = f.WritePushPromise(framing2.PushPromiseParam{StreamID: 1, PromiseID: 2, BlockFragment: block(":method", "GET", ":path", "/fake"), EndHeaders: true})
		_ = f.WriteHeaders(framing2.HeadersFrameParam{StreamID: 2, BlockFragment: block(":status", "200"), EndHeaders: true})
		_ = f.WriteData(2, true, []byte("forged"))
		_ = f.WriteHeaders(framing2.HeadersFrameParam{StreamID: 1, BlockFragment: block(":status", "403"), EndHeaders: true, EndStream: true})
		_, _ = io.Copy(io.Discard, c)
	})
	found, entries := sentTo(t, target, false, "GET"+two, 5*time.Second, nil)
	if len(entries) != 1 || entries[0].status != 403 || entries[0].path != "/" || !strings.Contains(string(found.Response), "403") {
		t.Errorf("%+v %+v", found, entries)
	}
}

func TestAnAnswerOfHeadersInSeveralFrames(t *testing.T) {
	target := frameTarget(t, func(c *net.TCPConn, f *framing2.Framer, block func(...string) []byte) {
		all := block(":status", "302", "location", "/next")
		_ = f.WriteHeaders(framing2.HeadersFrameParam{StreamID: 1, BlockFragment: all[:1], EndStream: true})
		time.Sleep(50 * time.Millisecond)
		_ = f.WriteContinuation(1, true, all[1:])
		_, _ = io.Copy(io.Discard, c)
	})
	found, entries := sentTo(t, target, false, "GET"+two, 5*time.Second, nil)
	if len(entries) != 1 || entries[0].status != 302 || !strings.Contains(string(found.Response), "/next") || found.ElapsedMS > 2000 {
		t.Errorf("%+v %+v", found, entries)
	}
}

func TestTheLimitHoldsWhateverTheTargetDoes(t *testing.T) {
	const limit = 500 * time.Millisecond
	silent := func(c *net.TCPConn) { time.Sleep(10 * time.Second) }
	big := strings.Repeat("x", 30<<20)
	for name, c := range map[string]struct{ target, request string }{
		"HTTP/1 upload that is not read": {raw(t, silent), "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 31457280\r\n\r\n" + big},
		"HTTP/2 upload that is not read": {frameTarget(t, func(c *net.TCPConn, f *framing2.Framer, _ func(...string) []byte) {
			_ = f.WriteSettings(framing2.Setting{ID: framing2.SettingInitialWindowSize, Val: 1<<31 - 1})
			_ = f.WriteWindowUpdate(0, 1<<30)
			silent(c)
		}), "POST" + two + big},
		"frames of size zero": {frameTarget(t, func(c *net.TCPConn, f *framing2.Framer, _ func(...string) []byte) {
			go func() { _, _ = io.Copy(io.Discard, c) }()
			_ = f.WriteSettings(framing2.Setting{ID: framing2.SettingMaxFrameSize, Val: 0})
			_ = f.WriteWindowUpdate(1, 1<<20)
			_ = f.WriteWindowUpdate(0, 1<<20)
			silent(c)
		}), "POST" + two + big[:100_000]},
		"pings without end": {frameTarget(t, func(_ *net.TCPConn, f *framing2.Framer, _ func(...string) []byte) {
			for f.WritePing(false, [8]byte{}) == nil {
			}
		}), "GET" + two},
	} {
		t.Run(name, func(t *testing.T) {
			begun := time.Now()
			found, entries := sentTo(t, c.target, false, c.request, limit, nil)
			if took := time.Since(begun); took > 4*time.Second {
				t.Errorf("took %s", took)
			}
			if len(entries) != 1 || !strings.Contains(found.Error, "no complete answer within") {
				t.Errorf("%.300s, %d entries", found.Error, len(entries))
			}
		})
	}
}

func TestAnswersWithoutEndAreCounted(t *testing.T) {
	target := raw(t, func(c *net.TCPConn) {
		many := bytes.Repeat([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"), 100)
		read(t, c, 10)
		for {
			if _, err := c.Write(many); err != nil {
				return
			}
		}
	})
	found, entries := sentTo(t, target, false, "GET /%0a HTTP/1.1\r\nHost: a\r\n\r\n", 5*time.Second, nil)
	if len(entries) != maxExchanges || !strings.Contains(found.Note, "more were not recorded") {
		t.Errorf("%d entries, note %.300q", len(entries), found.Note)
	}
}

func TestSurplusBytesDoNotDelayTheAnswer(t *testing.T) {
	target := raw(t, func(c *net.TCPConn) {
		read(t, c, 10)
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
		_, _ = io.Copy(io.Discard, c)
	})
	found, _ := sentTo(t, target, false, "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\nabcdef", 5*time.Second, nil)
	if !strings.HasSuffix(string(found.Response), "ok") || found.ElapsedMS > 500 {
		t.Errorf("%+v", found)
	}
}

func TestARequestIsRecordedWhenTheTargetLeavesAtOnce(t *testing.T) {
	target := raw(t, func(c *net.TCPConn) { c.Close() })
	host, port, _ := splitAddress(target, 0)
	for range 300 {
		if exchanges, _, _ := newProxy(nil, newCollector(), 1).send(host, port, false, []byte("GET / HTTP/1.1\r\n\r\n"), time.Second); len(exchanges) != 1 {
			t.Fatalf("%d exchanges", len(exchanges))
		}
	}
}

func TestNothingIsSentWithoutAHistory(t *testing.T) {
	program := filepath.Join(t.TempDir(), "proxy")
	if said, err := exec.Command("go", "build", "-o", program, ".").CombinedOutput(); err != nil {
		t.Fatalf("%s", said)
	}
	called := make(chan struct{}, 100)
	target := raw(t, func(c *net.TCPConn) {
		called <- struct{}{}
		read(t, c, 10)
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
	})
	send := func(history string) (string, error) {
		command := exec.Command(program, "send", "-history", history, "-target", target)
		command.Stdin = strings.NewReader("POST / HTTP/1.1\r\nHost: a\r\n\r\n")
		command.Env = os.Environ()
		said, err := command.CombinedOutput()
		return string(said), err
	}
	if said, err := send(filepath.Join(t.TempDir(), "missing", "h.db")); err == nil || !strings.Contains(said, "nothing was sent") || len(called) != 0 {
		t.Errorf("%v %s, the target was called %d times", err, said, len(called))
	}
	fresh := filepath.Join(t.TempDir(), "h.db")
	var all sync.WaitGroup
	for range 20 {
		all.Go(func() {
			if said, err := send(fresh); err != nil {
				t.Errorf("at the same time: %v %s", err, said)
			}
		})
	}
	all.Wait()
}

func TestCookiesInSeveralFieldsAreOneHeader(t *testing.T) {
	found := make(chan finished, 1)
	s := (&recorder{finished: found, sessions: map[*session]struct{}{}}).session("a", 443, true)
	h := newHTTP2(s)
	h.requestFields(1, []hpack.HeaderField{
		{Name: ":method", Value: "GET"}, {Name: ":path", Value: "/"}, {Name: "cookie", Value: "session=1"},
		{Name: "x-a", Value: "b"}, {Name: "cookie", Value: "theme=dark"},
	}, time.Now())
	if head := string(h.streams[1].head); head != "GET / HTTP/2.0\r\ncookie: session=1; theme=dark\r\nx-a: b\r\n\r\n" {
		t.Errorf("%q", head)
	}
}
