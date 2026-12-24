package main

import (
	"database/sql"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	framing2 "golang.org/x/net/http2"
)

func TestHTTP2CarriesForbiddenHeadersAndNamesWhatItCannot(t *testing.T) {
	target := frameTarget(t, func(_ *net.TCPConn, framer *framing2.Framer, fields func(...string) []byte) {
		_ = framer.WriteHeaders(framing2.HeadersFrameParam{StreamID: 1, BlockFragment: fields(":status", "200"), EndStream: true, EndHeaders: true})
		for {
			if _, err := framer.ReadFrame(); err != nil {
				return
			}
		}
	})
	request := "POST / HTTP/2\r\nhost: a\r\ntransfer-encoding: chunked\r\nconnection: x-real-ip\r\nno colon\r\n\r\n"
	found, entries := sentTo(t, target, false, request, 5*time.Second, nil)
	head := string(entries[0].request)
	if !strings.Contains(head, "transfer-encoding: chunked") || !strings.Contains(head, "connection: x-real-ip") {
		t.Errorf("sent %q", head)
	}
	if !strings.Contains(found.Note, `cannot carry the line "no colon"`) || found.Note != entries[0].note {
		t.Errorf("%+v, in the history %q", found, entries[0].note)
	}
}

func TestATargetWithoutHTTP2IsNamed(t *testing.T) {
	old := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer old.Close()
	found, _ := sentTo(t, old.Listener.Addr().String(), true, "GET / HTTP/2\r\nhost: a\r\n\r\n", 5*time.Second, nil)
	if !strings.Contains(found.Note, "was sent as HTTP/1.1") {
		t.Errorf("%+v", found)
	}
	found, _ = sentTo(t, old.Listener.Addr().String(), true, "GET / HTTP/1.1\r\nhost: a\r\n\r\n", 5*time.Second, nil)
	if found.Note != "" {
		t.Errorf("%+v", found)
	}
}

func TestABodyTheTargetDidNotTakeIsNamed(t *testing.T) {
	const size = 20 << 20 // more than the buffers of both sides
	body := strings.Repeat("x", size)
	target := raw(t, func(c *net.TCPConn) {
		read(t, c, 100)
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
		time.Sleep(time.Second)
	})
	found, _ := sentTo(t, target, false, "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 20971520\r\n\r\n"+body, 5*time.Second, nil)
	if !strings.HasSuffix(string(found.Response), "ok") || !strings.Contains(found.Note, "the target took only the first ") {
		t.Errorf("HTTP/1.1: %.200s %s %s", found.Response, found.Note, found.Error)
	}
	target = frameTarget(t, func(_ *net.TCPConn, framer *framing2.Framer, fields func(...string) []byte) {
		_ = framer.WriteHeaders(framing2.HeadersFrameParam{StreamID: 1, BlockFragment: fields(":status", "200"), EndStream: true, EndHeaders: true})
		for {
			if _, err := framer.ReadFrame(); err != nil {
				return
			}
		}
	})
	found, _ = sentTo(t, target, false, "POST / HTTP/2\r\nhost: a\r\n\r\n"+body, 5*time.Second, nil)
	if !strings.Contains(found.Note, "only the first 65535 of the 20971520 bytes of the body were sent") {
		t.Errorf("HTTP/2: %s %s", found.Note, found.Error)
	}
}

type fullDisk struct{}

func (fullDisk) Exec(string, ...any) (sql.Result, error) { return nil, errors.New("disk is full") }

func TestSentButNotRecordedIsAnError(t *testing.T) {
	e := finished{"a", 80, false, &exchange{method: "GET", path: "/"}}
	if _, err := keep(fullDisk{}, []finished{e}, 0); err == nil || !strings.Contains(err.Error(), "was sent, but could not be recorded: disk is full") {
		t.Errorf("%v", err)
	}
}

func TestTheRecorderKeepsWhatItCan(t *testing.T) {
	file := filepath.Join(t.TempDir(), "history.db")
	r, err := openRecorder(file)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.Exec("PRAGMA busy_timeout = 100"); err != nil {
		t.Fatal(err)
	}
	other, err := openHistory(file)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	lock, err := other.Begin()
	if err != nil {
		t.Fatal(err)
	}
	good := finished{"a", 80, false, &exchange{method: "GET", path: "/"}}.row()
	r.rows <- good // waits for the lock with the first try
	time.Sleep(20 * time.Millisecond)
	for range 5 {
		r.rows <- good
	}
	r.rows <- []any{"not a row"}
	r.rows <- good
	time.Sleep(200 * time.Millisecond)
	if err := lock.Rollback(); err != nil {
		t.Fatal(err)
	}
	r.close(10 * time.Second)
	var n int
	if err := other.QueryRow("SELECT count(*) FROM exchanges").Scan(&n); err != nil || n != 7 {
		t.Errorf("%d entries, %v", n, err)
	}
}
