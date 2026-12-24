package main

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
	"strings"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

// unpacked returns body without its compression, and whether that is all of it. A few
// kilobytes can unpack to gigabytes, so the result has a limit. What cannot be unpacked
// stays as it is.
func unpacked(body []byte, encoding string) (found []byte, whole bool) {
	if len(body) == 0 {
		return body, true
	}
	var r io.Reader
	var err error
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "gzip", "x-gzip", "deflate":
		r, err = inflater(body)
	case "br":
		r = brotli.NewReader(bytes.NewReader(body))
	case "zstd":
		var z *zstd.Decoder
		z, err = zstd.NewReader(bytes.NewReader(body), zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(8<<20))
		if err == nil {
			defer z.Close()
			r = z
		}
	default:
		return body, true
	}
	if err != nil {
		return body, true
	}
	found, err = io.ReadAll(io.LimitReader(r, bodyLimit+1))
	if len(found) == 0 && err != nil {
		return body, true
	}
	return found[:min(len(found), bodyLimit)], err == nil && len(found) <= bodyLimit
}

// inflater goes by the first bytes: servers mix the three formats up.
func inflater(body []byte) (io.Reader, error) {
	r := bufio.NewReader(bytes.NewReader(body))
	if len(body) > 1 && body[0] == 0x1f && body[1] == 0x8b {
		return gzip.NewReader(r)
	}
	if len(body) > 1 && body[0]&0x0f == 8 && (int(body[0])<<8|int(body[1]))%31 == 0 {
		return zlib.NewReader(r)
	}
	return flate.NewReader(r), nil
}
