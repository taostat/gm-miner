package main

import (
	"bytes"
	"context"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestUpstreamTransportClonesDefaultWithHTTP2Ping(t *testing.T) {
	defaultTransport, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		t.Fatal("http.DefaultTransport is not *http.Transport")
	}
	want := defaultTransport.Clone()
	transport := newUpstreamTransport()
	assertTransportClone(t, transport, want, "HTTP2", "DialContext")

	wantHTTP2 := &http.HTTP2Config{
		SendPingTimeout: 30 * time.Second,
		PingTimeout:     15 * time.Second,
	}
	if !reflect.DeepEqual(transport.HTTP2, wantHTTP2) {
		t.Fatalf("HTTP2 config = %#v, want %#v", transport.HTTP2, wantHTTP2)
	}
}

func TestUpstreamTransportDialsIPv4Only(t *testing.T) {
	listener, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	defer listener.Close()
	conn, err := newUpstreamTransport().DialContext(context.Background(), "tcp", listener.Addr().String())
	if err == nil {
		conn.Close()
		t.Fatal("dialed an IPv6 address")
	}
}

func assertTransportClone(t *testing.T, got, want *http.Transport, except ...string) {
	t.Helper()
	ignored := make(map[string]struct{}, len(except))
	for _, field := range except {
		ignored[field] = struct{}{}
	}

	gotValue := reflect.ValueOf(got).Elem()
	wantValue := reflect.ValueOf(want).Elem()
	typeOfTransport := gotValue.Type()
	for i := 0; i < typeOfTransport.NumField(); i++ {
		field := typeOfTransport.Field(i)
		if !field.IsExported() {
			continue
		}
		if _, skip := ignored[field.Name]; skip {
			continue
		}

		gotField := gotValue.Field(i)
		wantField := wantValue.Field(i)
		if gotField.Kind() == reflect.Func {
			if gotField.IsNil() != wantField.IsNil() ||
				(!gotField.IsNil() && gotField.Pointer() != wantField.Pointer()) {
				t.Errorf("%s differs from DefaultTransport clone", field.Name)
			}
			continue
		}
		if !reflect.DeepEqual(gotField.Interface(), wantField.Interface()) {
			t.Errorf("%s = %#v, want clone value %#v", field.Name, gotField.Interface(), wantField.Interface())
		}
	}
}

func TestNewServerTimeouts(t *testing.T) {
	server := newServer(http.NotFoundHandler())
	if server.ReadHeaderTimeout != 10*time.Second {
		t.Fatalf("ReadHeaderTimeout = %s, want 10s", server.ReadHeaderTimeout)
	}
	if server.ReadTimeout != 0 {
		t.Fatalf("ReadTimeout = %s, want unset", server.ReadTimeout)
	}
	if server.WriteTimeout != 0 {
		t.Fatalf("WriteTimeout = %s, want unset", server.WriteTimeout)
	}
	if server.IdleTimeout != 75*time.Second {
		t.Fatalf("IdleTimeout = %s, want 75s", server.IdleTimeout)
	}
}

func socketReady(path string) bool {
	conn, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func TestListenUnixReplacesStaleSocket(t *testing.T) {
	path := filepath.Join(t.TempDir(), "forwarder.sock")
	stale, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	stale.(*net.UnixListener).SetUnlinkOnClose(false)
	if err := stale.Close(); err != nil {
		t.Fatal(err)
	}
	if socketReady(path) {
		t.Fatal("stale socket reported ready")
	}

	listener, err := listenUnix(path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if !socketReady(path) {
		t.Fatal("live socket reported unavailable")
	}
}

func TestListenUnixRefusesNonSocketPath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "forwarder.sock")
	if err := os.WriteFile(path, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if listener, err := listenUnix(path); err == nil {
		listener.Close()
		t.Fatal("listenUnix accepted a regular file at the socket path")
	}
	if body, err := os.ReadFile(path); err != nil || string(body) != "keep" {
		t.Fatalf("existing path changed: body %q, error %v", body, err)
	}
}

func TestRunLogsWhyTheForwarderStopped(t *testing.T) {
	path := filepath.Join(t.TempDir(), "forwarder.sock")
	if err := os.WriteFile(path, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if code := run(log.New(&output, "", 0), path); code != 1 {
		t.Fatalf("run exit code = %d, want 1", code)
	}
	if got := output.String(); !strings.Contains(got, "forwarder stopped: socket path is not a socket") {
		t.Fatalf("log = %q, want the startup error", got)
	}
}
