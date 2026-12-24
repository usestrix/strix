package main

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
	"testing"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

func packers() map[string]func(io.Writer) io.WriteCloser {
	return map[string]func(io.Writer) io.WriteCloser{
		"gzip":     func(w io.Writer) io.WriteCloser { return gzip.NewWriter(w) },
		"deflate":  func(w io.Writer) io.WriteCloser { return zlib.NewWriter(w) },
		" Deflate": func(w io.Writer) io.WriteCloser { z, _ := flate.NewWriter(w, 5); return z },
		"br":       func(w io.Writer) io.WriteCloser { return brotli.NewWriter(w) },
		"zstd":     func(w io.Writer) io.WriteCloser { z, _ := zstd.NewWriter(w); return z },
	}
}

func TestUnpacked(t *testing.T) {
	for encoding, packer := range packers() {
		pack := func(content []byte) []byte {
			var out bytes.Buffer
			z := packer(&out)
			_, _ = z.Write(content)
			z.Close()
			return out.Bytes()
		}
		packed := pack([]byte("some readable text"))
		if got, whole := unpacked(packed, encoding); string(got) != "some readable text" || !whole {
			t.Errorf("%s: %q %v", encoding, got, whole)
		}
		if got, whole := unpacked(pack(make([]byte, 20<<20)), encoding); len(got) != bodyLimit || whole {
			t.Errorf("%s: a bomb gave %d bytes, whole: %v", encoding, len(got), whole)
		}
		if got, whole := unpacked([]byte("plain text"), encoding); string(got) != "plain text" || !whole {
			t.Errorf("%s: a false encoding gave %q %v", encoding, got, whole)
		}
		if encoding == "gzip" || encoding == "zstd" {
			if got, _ := unpacked(append(bytes.Clone(packed), packed...), encoding); len(got) != 36 {
				t.Errorf("%s: two parts gave %q", encoding, got)
			}
		}
	}
}

func TestTextAndExtension(t *testing.T) {
	if got := text("ä\xff\x00"); got != "ä\\xff\x00" {
		t.Errorf("%q", got)
	}
	for path, want := range map[string]string{"/a.php": "php", "/a.b/c": "", "/.bashrc": "", "/x.tar.gz/": "gz", "/a.": "", "": ""} {
		if got := extension(path); got != want {
			t.Errorf("%s: %q instead of %q", path, got, want)
		}
	}
}
