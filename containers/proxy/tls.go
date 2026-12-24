package main

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"
)

// secure speaks TLS with the target as the client would. What Go cannot do, such as the
// DHE key exchange of old servers, OpenSSL does.
func (p *proxy) secure(target *net.TCPConn, address string, hello *tls.ClientHelloInfo) (halfCloser, string, error) {
	var problem error
	if _, old := p.old.Load(address); !old {
		conn := tls.Client(target, &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // targets of a test often have bad certificates
			ServerName:         hello.ServerName,
			NextProtos:         hello.SupportedProtos,
			ClientSessionCache: p.sessions,
			MinVersion:         tls.VersionTLS10,
			CipherSuites:       allCiphers(),
			CurvePreferences:   curves,
			Renegotiation:      tls.RenegotiateFreelyAsClient,
		})
		_ = target.SetDeadline(time.Now().Add(connectTime))
		if problem = conn.Handshake(); problem == nil {
			_ = target.SetDeadline(time.Time{})
			return conn, conn.ConnectionState().NegotiatedProtocol, nil
		}
	}
	target.Close()
	conn, protocol, err := p.openSSL(address, hello)
	if err != nil {
		return nil, "", fmt.Errorf("TLS with the target failed: %v; %w", problem, err)
	}
	p.old.Store(address, true)
	return conn, protocol, nil
}

// child is a TLS connection that another process holds.
type child struct {
	in, out *os.File
	process *exec.Cmd
}

func (p *proxy) openSSL(address string, hello *tls.ClientHelloInfo) (halfCloser, string, error) {
	args := []string{
		"s_client", "-connect", address, "-quiet", "-brief", "-nocommands", "-min_protocol", "TLSv1",
		"-cipher", "ALL:COMPLEMENTOFALL:@SECLEVEL=0", "-legacy_server_connect", "-legacy_renegotiation",
	}
	if hello.ServerName != "" {
		args = append(args, "-servername", hello.ServerName)
	} else {
		args = append(args, "-noservername")
	}
	if p.upstream != "" {
		args = append(args, "-proxy", p.upstream)
	}
	protocol := ""
	if slices.Contains(hello.SupportedProtos, "http/1.1") {
		protocol = "http/1.1"
		args = append(args, "-alpn", protocol)
	}
	inRead, in, err := os.Pipe()
	if err != nil {
		return nil, "", err
	}
	defer inRead.Close()
	out, outWrite, err := os.Pipe()
	if err != nil {
		in.Close()
		return nil, "", err
	}
	defer outWrite.Close()
	c := &child{in, out, exec.Command("openssl", args...)} //nolint:gosec // no shell reads the arguments
	c.process.Stdin, c.process.Stdout = inRead, outWrite
	said, err := c.process.StderrPipe()
	if err == nil {
		err = c.process.Start()
	}
	if err != nil {
		in.Close()
		out.Close()
		return nil, "", fmt.Errorf("OpenSSL did not start: %w", err)
	}
	limit := time.AfterFunc(connectTime, func() { _ = c.process.Process.Kill() })
	defer limit.Stop()
	last := ""
	for lines := bufio.NewScanner(said); lines.Scan(); {
		if strings.HasPrefix(lines.Text(), "CONNECTION ESTABLISHED") {
			go func() { // it writes a few lines more, and has to be waited for
				for lines.Scan() {
				}
				_ = c.process.Wait()
			}()
			return c, protocol, nil
		}
		last = lines.Text()
	}
	in.Close()
	out.Close()
	_ = c.process.Process.Kill()
	_ = c.process.Wait()
	return nil, "", fmt.Errorf("OpenSSL: %s", last)
}

func (c *child) Read(b []byte) (int, error)        { return c.out.Read(b) }
func (c *child) Write(b []byte) (int, error)       { return c.in.Write(b) }
func (c *child) CloseWrite() error                 { return c.in.Close() }
func (c *child) SetReadDeadline(t time.Time) error { return c.out.SetReadDeadline(t) }

func (c *child) Close() error {
	c.in.Close()
	_ = c.process.Process.Kill()
	return c.out.Close()
}
