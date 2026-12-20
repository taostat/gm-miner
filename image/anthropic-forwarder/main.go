package main

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

const socketPath = "/var/lib/gm-miner/anthropic-forwarder/forwarder.sock"

func main() {
	// net/http can log raw bytes received on an idle connection. Only
	// emit the forwarder's fixed messages through its own logger.
	log.SetOutput(io.Discard)
	logger := log.New(os.Stderr, "", log.LstdFlags)
	if err := serve(logger); err != nil {
		// The supervisor logs each restart once.
		os.Exit(1)
	}
}

func newServer(handler http.Handler) *http.Server {
	return &http.Server{
		Handler:                      handler,
		ConnContext:                  targetContext,
		ConnState:                    targetState,
		DisableGeneralOptionsHandler: true, // Reject OPTIONS * in the handler.
		ErrorLog:                     discardLog,
		ReadHeaderTimeout:            10 * time.Second,
		IdleTimeout:                  75 * time.Second,
	}
}

func serve(logger *log.Logger) error {
	listener, err := listenUnix(socketPath)
	if err != nil {
		return err
	}
	defer os.Remove(socketPath)

	if err := os.Chmod(socketPath, 0o600); err != nil {
		_ = listener.Close()
		return err
	}

	server := newServer(newForwarder(newUpstreamTransport(), logger))

	serverErr := make(chan error, 1)
	go func() {
		serverErr <- server.Serve(targetListener{listener})
	}()

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(signals)

	select {
	case <-signals:
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := server.Shutdown(ctx); err != nil {
			_ = server.Close()
			return err
		}
	case err := <-serverErr:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}

	return nil
}

func newUpstreamTransport() *http.Transport {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.HTTP2 = &http.HTTP2Config{
		SendPingTimeout: 30 * time.Second,
		PingTimeout:     15 * time.Second,
	}
	dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	transport.DialContext = func(ctx context.Context, _, address string) (net.Conn, error) {
		return dialIPv4(ctx, dialer, address)
	}
	return transport
}

type contextDialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

func dialIPv4(ctx context.Context, dialer contextDialer, address string) (net.Conn, error) {
	return dialer.DialContext(ctx, "tcp4", address)
}

func listenUnix(path string) (net.Listener, error) {
	info, err := os.Lstat(path)
	if err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, errors.New("socket path is not a socket")
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return net.Listen("unix", path)
}
