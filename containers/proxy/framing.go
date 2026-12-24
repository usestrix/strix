package main

import (
	"bytes"
	"strconv"
	"strings"
)

const (
	// bodyLimit is how much of a body is recorded.
	bodyLimit = 10 << 20
	// headLimit is how much of a head is.
	headLimit = 1 << 20
)

type framingKind int

const (
	noBody framingKind = iota
	fixedLength
	chunked
	untilClose
)

// framing finds the end of an HTTP/1 body in bytes that arrive in any pieces.
type framing struct {
	kind framingKind
	left int // of the body, or of the current chunk
	done bool
	// clear says that no two programs should disagree about where the message ends.
	clear bool

	line    []byte // an unfinished line between chunks
	state   chunkState
	trailer []byte
}

type chunkState int

const (
	chunkSize chunkState = iota
	chunkData
	chunkEnd
	chunkTrailer
)

// take returns how many bytes of p belong to the body. What is content, without the
// framing of chunks, goes to content.
func (f *framing) take(p []byte, content func([]byte)) int {
	if f.done {
		return 0
	}
	switch f.kind {
	case noBody:
		f.done = true
		return 0
	case untilClose:
		content(p)
		return len(p)
	case fixedLength:
		n := min(len(p), f.left)
		content(p[:n])
		f.left -= n
		f.done = f.left == 0
		return n
	}
	used := 0
	for used < len(p) && !f.done {
		if f.kind == untilClose { // a broken chunk size: nobody knows where this ends
			content(p[used:])
			return len(p)
		}
		if f.state == chunkData {
			n := min(len(p)-used, f.left)
			content(p[used : used+n])
			used += n
			if f.left -= n; f.left == 0 {
				f.state = chunkEnd
			}
			continue
		}
		end := bytes.IndexByte(p[used:], '\n')
		if end < 0 {
			f.line = append(f.line, p[used:]...)
			used = len(p)
			if len(f.line) > headLimit {
				f.kind, f.line = untilClose, nil
			}
			break
		}
		line := append(f.line, p[used:used+end+1]...)
		used += end + 1
		f.line = nil
		f.endOfLine(line)
	}
	return used
}

func (f *framing) endOfLine(line []byte) {
	text := strings.TrimRight(string(line), "\r\n")
	switch f.state {
	case chunkEnd:
		f.state = chunkSize
	case chunkTrailer:
		if text == "" {
			f.done = true
		} else if len(f.trailer) < headLimit {
			f.trailer = append(f.trailer, line...)
		}
	case chunkSize:
		size, _, _ := strings.Cut(text, ";")
		n, err := strconv.ParseInt(strings.TrimSpace(size), 16, strconv.IntSize)
		switch {
		case err != nil || n < 0:
			f.kind = untilClose
		case n == 0:
			f.state = chunkTrailer
		default:
			f.left, f.state = int(n), chunkData
		}
	}
}

// headEnd returns the index after the empty line that ends a head, or -1. Only the
// part from from on is new.
func headEnd(head []byte, from int) int {
	for i := max(0, from-3); ; {
		n := bytes.IndexByte(head[i:], '\n')
		if n < 0 {
			return -1
		}
		i += n + 1
		rest := head[i:]
		if len(rest) > 0 && rest[0] == '\n' {
			return i + 1
		}
		if len(rest) > 1 && rest[0] == '\r' && rest[1] == '\n' {
			return i + 2
		}
	}
}

// values returns the values of a header in the order they were sent.
func values(head []byte, name string) []string {
	var found []string
	for i, line := range strings.Split(string(head), "\n") {
		key, value, ok := strings.Cut(line, ":")
		if i > 0 && ok && strings.EqualFold(strings.TrimSpace(key), name) {
			found = append(found, strings.TrimSpace(value))
		}
	}
	return found
}

func hasToken(values []string, token string) bool {
	for _, value := range values {
		for part := range strings.SplitSeq(value, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

// lengthOf reads Content-Length; ok is false when there is none that can be used.
func lengthOf(lengths []string) (n int, ok bool) {
	if len(lengths) == 0 {
		return 0, false
	}
	n, err := strconv.Atoi(lengths[0])
	return n, err == nil && n >= 0 && lengths[0][0] != '+'
}

func isChunked(encodings []string) bool {
	if len(encodings) == 0 {
		return false
	}
	parts := strings.Split(encodings[len(encodings)-1], ",")
	return strings.EqualFold(strings.TrimSpace(parts[len(parts)-1]), "chunked")
}

func requestFraming(head []byte) framing {
	encodings, lengths := values(head, "transfer-encoding"), values(head, "content-length")
	n, ok := lengthOf(lengths)
	switch {
	case isChunked(encodings):
		plain := len(encodings) == 1 && encodings[0] == "chunked"
		return framing{kind: chunked, clear: plain && len(lengths) == 0}
	case ok && n > 0:
		return framing{kind: fixedLength, left: n, clear: len(lengths) == 1 && len(encodings) == 0}
	}
	return framing{kind: noBody, done: true, clear: len(encodings) == 0 && (len(lengths) == 0 || ok && len(lengths) == 1)}
}

func responseFraming(head []byte, status int, method string) framing {
	encodings, lengths := values(head, "transfer-encoding"), values(head, "content-length")
	n, ok := lengthOf(lengths)
	switch {
	case method == "HEAD" || status == 204 || status == 304 || status < 200:
		return framing{kind: noBody, done: true}
	case isChunked(encodings):
		return framing{kind: chunked}
	case len(encodings) == 0 && ok:
		return framing{kind: fixedLength, left: n, done: n == 0}
	}
	return framing{kind: untilClose}
}
