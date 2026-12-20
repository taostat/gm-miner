package main

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"strings"
)

// Envoy passes literal percent signs, but net/http rejects an incomplete
// path escape before calling the handler. Temporarily mark the first path %
// as a query delimiter so net/http treats the remainder as opaque bytes.
// Envoy sends one HTTP/1.1 request at a time on each socket. Leave all
// framing, header and body reads to net/http.
type targetListener struct{ net.Listener }

func (l targetListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &targetConn{Conn: conn}, nil
}

type targetConn struct {
	net.Conn
	inTarget, done, masked bool
}

func (c *targetConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if c.done {
		return n, err
	}
	data := p[:n]
	if !c.inTarget {
		i := bytes.IndexByte(data, ' ')
		if i < 0 {
			return n, err
		}
		c.inTarget = true
		data = data[i+1:]
	}
	if i := bytes.IndexAny(data, " %?\r\n"); i >= 0 {
		c.done = true
		if data[i] == '%' {
			data[i] = '?'
			c.masked = true
		}
	}
	return n, err
}

type targetKey struct{}

func targetContext(ctx context.Context, conn net.Conn) context.Context {
	return context.WithValue(ctx, targetKey{}, conn)
}

func targetState(conn net.Conn, state http.ConnState) {
	c, ok := conn.(*targetConn)
	if !ok {
		return
	}
	switch state {
	case http.StateActive:
		// Stop scanning before any reads of the request body.
		c.done = true
	case http.StateIdle:
		// net/http has finished the request and stopped its background read.
		c.inTarget, c.done, c.masked = false, false, false
	}
}

func originalTarget(r *http.Request) string {
	if c, ok := r.Context().Value(targetKey{}).(*targetConn); ok && c.masked {
		return strings.Replace(r.RequestURI, "?", "%", 1)
	}
	return r.RequestURI
}
