package main

import (
	"io"
	"net"
	"sync"
)

// oneConnListener is a net.Listener that hands out exactly one connection:
// the decrypted tunnel. It lets a normal http.Server serve that tunnel, so
// streaming, flushing and keep-alive all work without extra code.
type oneConnListener struct {
	conn net.Conn
	once sync.Once // makes "hand out the conn" happen at most once
}

// Accept returns the tunnel the first time, then io.EOF ("no more").
// http.Server.Serve then stops accepting, but keeps serving the conn it got.
func (l *oneConnListener) Accept() (net.Conn, error) {
	var c net.Conn
	l.once.Do(func() { c = l.conn })
	if c == nil {
		return nil, io.EOF
	}
	return c, nil
}

// Close does nothing: the server that is serving the conn closes it when done.
func (l *oneConnListener) Close() error { return nil }

func (l *oneConnListener) Addr() net.Addr { return l.conn.LocalAddr() }
