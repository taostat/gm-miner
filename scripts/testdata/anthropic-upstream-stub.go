package main

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type requestRecord struct {
	Path    string              `json:"path"`
	Host    string              `json:"host"`
	Headers map[string][]string `json:"headers"`
}

var recordsMu sync.Mutex

func main() {
	dir := flag.String("dir", "/test", "shared test directory")
	certPath := flag.String("cert", "/test/upstream-server.pem", "TLS certificate")
	keyPath := flag.String("key", "/test/upstream-server.key", "TLS private key")
	flag.Parse()

	certificate, err := tls.LoadX509KeyPair(*certPath, *keyPath)
	if err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/messages", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read body", http.StatusBadRequest)
			return
		}

		var request struct {
			Case string `json:"case"`
		}
		_ = json.Unmarshal(body, &request)
		switch request.Case {
		case "flush":
			stream(w, r, *dir, "flush")
			return
		case "disconnect":
			stream(w, r, *dir, "disconnect")
			return
		}

		if err := appendRecord(*dir, requestRecord{
			Path:    r.URL.RequestURI(),
			Host:    r.Host,
			Headers: snapshotHeaders(r.Header),
		}); err != nil {
			http.Error(w, "record request", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	})

	listener, err := net.Listen("tcp", "127.0.0.1:443")
	if err != nil {
		log.Fatal(err)
	}
	server := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	tlsListener := tls.NewListener(listener, &tls.Config{
		Certificates: []tls.Certificate{certificate},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
	})
	if err := writeMarker(*dir, "upstream-ready"); err != nil {
		log.Fatal(err)
	}
	if err := server.Serve(tlsListener); !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

func snapshotHeaders(headers http.Header) map[string][]string {
	result := make(map[string][]string, len(headers))
	for name, values := range headers {
		result[strings.ToLower(name)] = append([]string(nil), values...)
	}
	return result
}

func appendRecord(dir string, record requestRecord) error {
	recordsMu.Lock()
	defer recordsMu.Unlock()

	file, err := os.OpenFile(filepath.Join(dir, "anthropic-requests.jsonl"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer file.Close()
	return json.NewEncoder(file).Encode(record)
}

func stream(w http.ResponseWriter, r *http.Request, dir, mode string) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming is unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	if _, err := io.WriteString(w, "event: first\ndata: first\n\n"); err != nil {
		return
	}
	flusher.Flush()
	_ = writeMarker(dir, mode+"-first")

	if mode == "flush" {
		if !waitForMarker(filepath.Join(dir, "flush-client-first"), 6*time.Second) {
			_ = writeMarker(dir, "flush-timeout")
			return
		}
		_ = writeMarker(dir, "flush-second")
	} else {
		timer := time.NewTimer(4 * time.Second)
		defer timer.Stop()
		select {
		case <-r.Context().Done():
			_ = writeMarker(dir, "disconnect-cancelled")
			return
		case <-timer.C:
			// A live request receives a second event and marks the test failed.
		}
	}

	if _, err := io.WriteString(w, "event: second\ndata: second\n\n"); err != nil {
		_ = writeMarker(dir, mode+"-write-failure")
		return
	}
	flusher.Flush()
	_ = writeMarker(dir, mode+"-end")
}

func waitForMarker(path string, timeout time.Duration) bool {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		if _, err := os.Stat(path); err == nil {
			return true
		}
		select {
		case <-ticker.C:
		case <-deadline.C:
			return false
		}
	}
}

func writeMarker(dir, name string) error {
	value := []byte(fmt.Sprintf("%d\n", time.Now().UnixNano()))
	return os.WriteFile(filepath.Join(dir, name), value, 0o644)
}
