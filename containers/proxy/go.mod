module github.com/jakobkretz/amberowl/containers/proxy

go 1.26.0

toolchain go1.27.5

// Test targets have odd certificates, which Go no longer accepts by default. Old versions
// and ciphers of TLS are allowed in certs.go and proxy.go.
godebug (
	rsa1024min=0
	tlssha1=1
	x509negativeserial=1
)

require (
	github.com/andybalholm/brotli v1.3.0
	github.com/klauspost/compress v1.21.0
	golang.org/x/net v0.65.0
	modernc.org/sqlite v1.64.0
)

require (
	github.com/dustin/go-humanize v1.1.0 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/mattn/go-isatty v0.0.24 // indirect
	github.com/ncruces/go-strftime v1.1.0 // indirect
	github.com/remyoudompheng/bigfft v0.0.0-20230129092748-24d4a6f8daec // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	modernc.org/libc v1.80.1 // indirect
	modernc.org/mathutil v1.7.1 // indirect
	modernc.org/memory v1.12.1 // indirect
)
