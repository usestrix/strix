package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func answering(t *testing.T, body string) string {
	t.Helper()
	return raw(t, func(c *net.TCPConn) {
		for r := bufio.NewReader(c); ; {
			request, err := http.ReadRequest(r)
			if err != nil {
				return
			}
			time.Sleep(50 * time.Millisecond)
			fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s%s", len(body)+len(request.URL.Path), body, request.URL.Path)
		}
	})
}

func bodies(t *testing.T, c net.Conn, n int) string {
	t.Helper()
	var all []string
	for r := bufio.NewReader(c); len(all) < n; {
		response, err := http.ReadResponse(r, nil)
		if err != nil {
			t.Error(err)
			break
		}
		body, _ := io.ReadAll(response.Body)
		all = append(all, string(body))
	}
	return strings.Join(all, " ")
}

func TestSeveralRequestsAtOnceKeepTheirOrder(t *testing.T) {
	a, b := answering(t, "a"), answering(t, "b")
	r := start(t)
	c := r.dial()
	for i, address := range []string{a, a, b, a} {
		fmt.Fprintf(c, "GET http://%s/%d HTTP/1.1\r\nHost: x\r\n\r\n", address, i)
	}
	if got := bodies(t, c, 4); got != "a/0 a/1 b/2 a/3" {
		t.Error(got)
	}
	r.entries(4)
}

func TestClientsThatStopSendingGetTheirAnswer(t *testing.T) {
	address := answering(t, "a")
	r := start(t)
	plain, tunnel := r.dial(), r.tunnel(address)
	fmt.Fprintf(plain, "GET http://%s/1 HTTP/1.1\r\nHost: x\r\n\r\n", address)
	fmt.Fprint(tunnel, "GET /1 HTTP/1.1\r\nHost: x\r\n\r\n")
	for _, c := range []*net.TCPConn{plain, tunnel} {
		_ = c.CloseWrite()
		if got := bodies(t, c, 1); got != "a/1" {
			t.Error(got)
		}
	}
}

// A request must never reach the host of an earlier one, or its cookies would, too.
func TestRequestsAfterOddOnesReachTheirOwnHost(t *testing.T) {
	for _, odd := range []string{"Upgrade: h2c\r\n\r\n", "Transfer-Encoding: x\r\n\r\n", "Content-Length: 0\r\nContent-Length: 0\r\n\r\n"} {
		a := raw(t, func(c *net.TCPConn) {
			for r := bufio.NewReader(c); ; {
				line, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if strings.Contains(line, "/2") {
					t.Error("the first host got the request for the second")
				}
				if line == "\r\n" {
					fmt.Fprint(c, "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\na")
				}
			}
		})
		b := answering(t, "b")
		c := start(t).dial()
		fmt.Fprintf(c, "GET http://%s/1 HTTP/1.1\r\nHost: x\r\n%s", a, odd)
		if got := bodies(t, c, 1); got != "a" {
			t.Error(got)
		}
		fmt.Fprintf(c, "GET http://%s/2 HTTP/1.1\r\nHost: x\r\n\r\n", b)
		if got := bodies(t, c, 1); got != "b/2" {
			t.Error(got)
		}
	}
}

func TestAnUnfinishedHeadReachesTheTarget(t *testing.T) {
	for _, half := range []bool{false, true} {
		seen := make(chan string, 1)
		address := raw(t, func(c *net.TCPConn) {
			b := make([]byte, 100)
			n, _ := io.ReadAtLeast(c, b, 5)
			seen <- string(b[:n])
			fmt.Fprint(c, "old")
		})
		c := start(t).dial()
		fmt.Fprintf(c, "GET http://%s/\r\n", address)
		if half {
			_ = c.CloseWrite()
		}
		if got := <-seen; got != "GET /\r\n" {
			t.Errorf("%q", got)
		}
		if got, _ := io.ReadAll(c); string(got) != "old" {
			t.Errorf("%q", got)
		}
	}
}

func TestAnEarlyAnswerIsNotLostInAReset(t *testing.T) {
	address := raw(t, func(c *net.TCPConn) {
		read(t, c, 10)
		fmt.Fprint(c, "HTTP/1.1 413 Too large\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno")
		_ = c.CloseWrite()
		_, _ = io.Copy(io.Discard, c)
	})
	r := start(t)
	for range 10 {
		c := r.dial()
		fmt.Fprintf(c, "POST http://%s/ HTTP/1.1\r\nContent-Length: 5000000\r\n\r\n", address)
		go func() { _, _ = c.Write(make([]byte, 5000000)) }()
		time.Sleep(20 * time.Millisecond)
		if got, err := io.ReadAll(c); !strings.HasSuffix(string(got), "\r\n\r\nno") || err != nil {
			t.Errorf("%q %v", got, err)
		}
	}
}

func TestASlowAnswerIsNotCutAfterTheClientStopsSending(t *testing.T) {
	address := raw(t, func(c *net.TCPConn) {
		read(t, c, 10)
		fmt.Fprint(c, "HTTP/1.1 200 OK\r\n\r\n")
		for range 10 {
			fmt.Fprint(c, "x")
			time.Sleep(100 * time.Millisecond)
		}
	})
	r := startWith(t, func(p *proxy) { p.linger = 300 * time.Millisecond })
	plain, tunnel := r.dial(), r.tunnel(address)
	fmt.Fprintf(plain, "GET http://%s/ HTTP/1.1\r\n\r\n", address)
	fmt.Fprint(tunnel, "GET / HTTP/1.1\r\n\r\n")
	for _, c := range []*net.TCPConn{plain, tunnel} {
		_ = c.CloseWrite()
	}
	for _, c := range []*net.TCPConn{plain, tunnel} {
		if got, _ := io.ReadAll(c); !strings.HasSuffix(string(got), "xxxxxxxxxx") {
			t.Errorf("%q", got)
		}
	}
	r.entries(2)
}

func TestAnEmptyLineAfterAnAnswer(t *testing.T) {
	const ok = "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx\r\n"
	found := recorded(t, nil, "GET /1 HTTP/1.1\r\n\r\n", ok, "GET /2 HTTP/1.1\r\n\r\n", ok)
	if len(found) != 2 || found[1].status != 200 || len(found[1].notes) > 0 {
		t.Errorf("%+v", found)
	}
}
