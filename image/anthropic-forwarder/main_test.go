package main

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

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
