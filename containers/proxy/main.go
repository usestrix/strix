// Command amberowl-proxy passes a scan's HTTP traffic on, byte for byte, and records it.
//
//	amberowl-proxy -listen 127.0.0.1:48080 -history FILE -ca FOLDER
//	amberowl-proxy send -history FILE -target HOST:PORT [-tls] < REQUEST
//
// It runs inside the sandbox. The bytes go through unchanged; a copy of them is taken
// apart and written to the history, a SQLite file that strix/tools/proxy/history_store.py
// searches. An error in reading the copy therefore never changes the traffic.
package main

import (
	"errors"
	"flag"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "send" {
		if err := sendCommand(os.Args[2:]); err != nil {
			log.Fatal(err)
		}
		return
	}
	listen := flag.String("listen", "127.0.0.1:48080", "address to listen on")
	history := flag.String("history", "", "SQLite file for the recorded traffic")
	folder := flag.String("ca", ".", "folder with ca.crt and ca.key, made when they are missing")
	upstream := flag.String("upstream", "", "host:port of an HTTP proxy that is the way out")
	flag.Parse()
	if *history == "" || flag.NArg() > 0 {
		flag.Usage()
		os.Exit(2)
	}
	ca, err := openAuthority(*folder)
	if err != nil {
		log.Fatalf("Could not open the certificate authority: %v", err)
	}
	out, err := openRecorder(*history)
	if err != nil {
		log.Fatalf("Could not open the history: %v", err)
	}
	l, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
	go func() { <-stop; l.Close() }()
	p := newProxy(ca, out, l.Addr().(*net.TCPAddr).Port)
	p.upstream = *upstream
	accept(l, p)
	out.close(10 * time.Second)
}

func accept(l net.Listener, p *proxy) {
	for {
		c, err := l.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil { // too many open files, for example
			log.Print(err)
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go p.serve(c.(*net.TCPConn))
	}
}
