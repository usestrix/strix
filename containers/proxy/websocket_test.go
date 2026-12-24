package main

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"testing"
	"time"
)

func message(first byte, masked bool, content []byte) []byte {
	out := []byte{first, 0}
	switch {
	case len(content) > 65535:
		out[1] = 127
		out = binary.BigEndian.AppendUint64(out, uint64(len(content)))
	case len(content) > 125:
		out[1] = 126
		out = binary.BigEndian.AppendUint16(out, uint16(len(content)))
	default:
		out[1] = byte(len(content))
	}
	if !masked {
		return append(out, content...)
	}
	out[1] |= 0x80
	mask := []byte{1, 2, 3, 4}
	out = append(out, mask...)
	for i, b := range content {
		out = append(out, b^mask[i%4])
	}
	return out
}

// packer packs messages that refer to the ones before, as permessage-deflate does.
func packer() func([]byte) []byte {
	var packed bytes.Buffer
	z, _ := flate.NewWriter(&packed, flate.BestCompression)
	return func(text []byte) []byte {
		packed.Reset()
		_, _ = z.Write(text)
		_ = z.Flush()
		return bytes.Clone(packed.Bytes()[:packed.Len()-4])
	}
}

func TestWebSocketMessages(t *testing.T) {
	long := bytes.Repeat([]byte("0123456789"), 7000)
	pack := packer()
	var sent []byte
	sent = append(sent, message(0x01, true, []byte("par"))...) // in two parts, with a ping between
	sent = append(sent, message(0x89, true, []byte("ping"))...)
	sent = append(sent, message(0x80, true, []byte("ts"))...)
	sent = append(sent, message(0x82, true, long)...)
	sent = append(sent, message(0x81, true, nil)...)
	sent = append(sent, message(0xc1, true, pack([]byte("hello hello hello")))...)
	sent = append(sent, message(0xc1, true, pack([]byte("hello hello hello")))...) // refers to the one before
	want := []string{"parts", string(long), "", "hello hello hello", "hello hello hello"}

	for _, size := range []int{1, 7, len(sent)} {
		out := &recorder{finished: make(chan finished, 20), sessions: map[*session]struct{}{}}
		s := out.session("h", 1, true)
		s.reader = newWebSocket(s, &exchange{path: "/ws?a", status: 101})
		for from := 0; from < len(sent); from += size {
			s.see(true, sent[from:min(from+size, len(sent))])
		}
		s.see(false, message(0x01, false, []byte("cut")))
		s.end(false, noteTargetLeft)
		for i, text := range want {
			if e := <-out.finished; string(e.request.data) != text || e.path != "/ws?a" || len(e.notes) > 0 {
				t.Errorf("pieces of %d, message %d: %.40q %v", size, i, e.request.data, e.notes)
			}
		}
		if e := <-out.finished; string(e.answer.data) != "cut" || e.status != 101 || len(e.notes) != 1 {
			t.Errorf("%+v", e)
		}
		if len(out.finished) > 0 {
			t.Error("too many entries")
		}
	}
}

// Whatever a target sends, reading it must neither stop nor crash the proxy.
func FuzzReadingTheCopy(f *testing.F) {
	f.Add([]byte("GET / HTTP/1.1\r\n\r\n"), []byte("HTTP/1.1 101 X\r\nUpgrade: websocket\r\n\r\n\x81\x02hi"), byte(3))
	f.Add([]byte("GET / HTTP/1.1\r\n\r\n"), []byte("HTTP/1.1 101 X\r\nUpgrade: h2c\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00"), byte(5))
	f.Add([]byte("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nabcde\r\n0\r\n\r\n"), []byte("HTTP/1.1 200\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n"), byte(1))
	f.Add([]byte(preface+"\x00\x00\x01\x01\x05\x00\x00\x00\x01\x82"), []byte("\x00\x00\x01\x01\x05\x00\x00\x00\x01\x88"), byte(4))
	f.Fuzz(func(t *testing.T, client, target []byte, size byte) {
		out := &recorder{finished: make(chan finished), sessions: map[*session]struct{}{}}
		done := make(chan struct{})
		go func() {
			defer close(done)
			for e := range out.finished {
				e.row()
			}
		}()
		s := out.session("h", 1, false)
		step := int(size) + 1
		for from := 0; from < max(len(client), len(target)); from += step {
			if from < len(client) {
				s.see(true, client[from:min(from+step, len(client))])
			}
			if from < len(target) {
				s.see(false, target[from:min(from+step, len(target))])
			}
		}
		s.end(true, noteTargetLeft)
		close(out.finished)
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("still running")
		}
	})
}
