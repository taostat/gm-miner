package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

type logWriterFunc func([]byte) (int, error)

func (f logWriterFunc) Write(value []byte) (int, error) {
	return f(value)
}

func TestForwarderPreservesGatewayHeadersAndRemovesProxyHeaders(t *testing.T) {
	var got *http.Request
	transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		got = request
		return stubResponse(request, http.StatusOK, "ok"), nil
	})

	const query = "stream=true&cursor=a;b%23c%2f?/d"
	request := httptest.NewRequest(http.MethodPost, "/v1/messages?"+query, nil)
	request.Body = io.NopCloser(strings.NewReader("payload"))
	request.ContentLength = 7
	forwarded := http.Header{
		"Accept":            {"application/json"},
		"Accept-Encoding":   {"gzip"},
		"Anthropic-Beta":    {"beta-one", "beta-two"},
		"Anthropic-Version": {"2023-06-01"},
		"Content-Length":    {"7"},
		"Content-Type":      {"application/json"},
		"Traceparent":       {"00-00000000000000000000000000000001-0000000000000001-00"},
		"User-Agent":        {"gateway-test/1"},
		"X-Api-Key":         {"test-key"},
		"X-Multi-Value":     {"first", "second"},
	}
	stripped := http.Header{
		"X-Forwarded-For":       {"192.0.2.1"},
		"X-Forwarded-Host":      {"gateway.test"},
		"X-Forwarded-Proto":     {"https"},
		"X-Envoy-Attempt-Count": {"1"},
		"X-Request-Id":          {"request-id"},
		"Connection":            {"keep-alive, X-Hop-By-Hop, Upgrade"},
		"Keep-Alive":            {"timeout=5"},
		"Proxy-Authenticate":    {"Basic realm=upstream"},
		"Proxy-Connection":      {"keep-alive"},
		"Proxy-Authorization":   {"Basic c2VjcmV0"},
		"Te":                    {"trailers"},
		"Trailer":               {"X-Trailer"},
		"Upgrade":               {"websocket"},
		"X-Hop-By-Hop":          {"remove"},
	}
	request.Header = http.Header{}
	maps.Copy(request.Header, forwarded)
	maps.Copy(request.Header, stripped)

	recorder := httptest.NewRecorder()
	newForwarder(transport, discardLog).ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusOK)
	}
	if got == nil {
		t.Fatal("upstream transport was not called")
	}
	if got.URL.Scheme != "https" || got.URL.Host != upstreamHost || got.Host != upstreamHost {
		t.Fatalf("upstream target = URL %q Host %q, want https://%s and Host %s", got.URL, got.Host, upstreamHost, upstreamHost)
	}
	if got.URL.Path != "/v1/messages" || got.URL.RawQuery != query {
		t.Errorf("path/query = %q?%q", got.URL.Path, got.URL.RawQuery)
	}
	if got.ContentLength != 7 {
		t.Fatalf("Content-Length = %d, want 7", got.ContentLength)
	}

	for name, want := range forwarded {
		if values := got.Header.Values(name); !reflect.DeepEqual(values, want) {
			t.Errorf("%s values = %#v, want %#v", name, values, want)
		}
	}
	for name := range stripped {
		if values := got.Header.Values(name); len(values) != 0 {
			t.Errorf("%s survived with values %#v", name, values)
		}
	}
}

func TestForwarderNegotiatesHTTP2AndHTTP11(t *testing.T) {
	for _, test := range []struct {
		name      string
		http2     bool
		wantMajor int
	}{
		{name: "http2", http2: true, wantMajor: 2},
		{name: "http11", http2: false, wantMajor: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			var protocol atomic.Int32
			transport := startTLSServer(t, test.http2, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				protocol.Store(int32(r.ProtoMajor))
				if len(r.Trailer) != 0 {
					t.Errorf("upstream received trailer declarations: %v", r.Trailer)
				}
				if r.Host != upstreamHost || len(r.Header.Values("User-Agent")) > 0 {
					t.Errorf("unexpected host %q or user agent %q", r.Host, r.UserAgent())
				}
				for name, want := range map[string][]string{
					"Anthropic-Beta": {"beta-one", "beta-two"},
					"Traceparent":    {"00-00000000000000000000000000000001-0000000000000001-00"},
				} {
					if got := r.Header.Values(name); !reflect.DeepEqual(got, want) {
						t.Errorf("%s = %q, want %q", name, got, want)
					}
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			front := startForwarderServer(t, newForwarder(transport, discardLog))

			request, err := http.NewRequest(http.MethodPost, front.URL+"/v1/messages", strings.NewReader("{}"))
			if err != nil {
				t.Fatal(err)
			}
			request.ContentLength = -1
			request.Trailer = http.Header{"X-Request-Id": {"local-id"}}
			request.Header.Set("User-Agent", "")
			request.Header.Add("Anthropic-Beta", "beta-one")
			request.Header.Add("Anthropic-Beta", "beta-two")
			request.Header.Set("Traceparent", "00-00000000000000000000000000000001-0000000000000001-00")
			response, err := front.Client().Do(request)
			if err != nil {
				t.Fatal(err)
			}
			response.Body.Close()
			if got := int(protocol.Load()); got != test.wantMajor {
				t.Fatalf("upstream HTTP major version = %d, want %d", got, test.wantMajor)
			}
		})
	}
}

func TestForwarderFlushesSSEEvents(t *testing.T) {
	releaseSecond := make(chan struct{})
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(releaseSecond) })

	transport := startTLSServer(t, false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, ok := w.(http.Flusher)
		if !ok {
			t.Error("upstream response does not support flushing")
			return
		}
		_, _ = io.WriteString(w, "data: first\n\n")
		flusher.Flush()
		select {
		case <-releaseSecond:
		case <-r.Context().Done():
			return
		}
		_, _ = io.WriteString(w, "data: second\n\n")
		flusher.Flush()
	}))
	front := startForwarderServer(t, newForwarder(transport, discardLog))

	response, err := front.Client().Get(front.URL + "/v1/messages")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	reader := bufio.NewReader(response.Body)
	line, err := reader.ReadString('\n')
	if err != nil || line != "data: first\n" {
		t.Fatalf("first SSE line = %q, %v", line, err)
	}
	line, err = reader.ReadString('\n')
	if err != nil || line != "\n" {
		t.Fatalf("first SSE separator = %q, %v", line, err)
	}

	secondEvent := make(chan string, 1)
	go func() {
		line, _ := reader.ReadString('\n')
		secondEvent <- line
	}()
	select {
	case line := <-secondEvent:
		t.Fatalf("received the next event before the upstream sent it: %q", line)
	case <-time.After(150 * time.Millisecond):
	}

	releaseOnce.Do(func() { close(releaseSecond) })
	if line := waitFor(t, secondEvent, "the second SSE event"); line != "data: second\n" {
		t.Fatalf("second SSE line = %q", line)
	}
}

func TestForwarderGzipBehavior(t *testing.T) {
	plain := []byte("decoded response payload")
	compressed := gzipBytes(t, plain)
	compressedLength := strconv.Itoa(len(compressed))
	for _, test := range []struct {
		name           string
		http2          bool
		acceptEncoding string
		wantBody       []byte
		wantEncoding   string
		wantLength     string
	}{
		{
			name: "http11 gateway encoding passes through", acceptEncoding: "gzip",
			wantBody: compressed, wantEncoding: "gzip", wantLength: compressedLength,
		},
		{name: "http11 transport compression is decoded", wantBody: plain},
		{
			name: "http2 gateway encoding passes through", http2: true, acceptEncoding: "gzip",
			wantBody: compressed, wantEncoding: "gzip", wantLength: compressedLength,
		},
		{name: "http2 transport compression is decoded", http2: true, wantBody: plain},
	} {
		t.Run(test.name, func(t *testing.T) {
			transport := startTLSServer(t, test.http2, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if (r.ProtoMajor == 2) != test.http2 {
					t.Errorf("unexpected upstream protocol %s", r.Proto)
				}
				if got := r.Header.Values("Accept-Encoding"); !reflect.DeepEqual(got, []string{"gzip"}) {
					t.Errorf("upstream Accept-Encoding = %q, want [gzip]", got)
				}
				w.Header().Set("Content-Encoding", "gzip")
				w.Header().Set("Content-Length", compressedLength)
				_, _ = w.Write(compressed)
			}))
			front := startForwarderServer(t, newForwarder(transport, discardLog))
			client := front.Client()
			frontTransport := client.Transport.(*http.Transport).Clone()
			frontTransport.DisableCompression = true
			client.Transport = frontTransport

			request, err := http.NewRequest(http.MethodGet, front.URL+"/v1/messages", nil)
			if err != nil {
				t.Fatal(err)
			}
			if test.acceptEncoding != "" {
				request.Header.Set("Accept-Encoding", test.acceptEncoding)
			}
			response, err := client.Do(request)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			body, err := io.ReadAll(response.Body)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(body, test.wantBody) {
				t.Fatalf("response body = %q, want %q", body, test.wantBody)
			}
			if got := response.Header.Get("Content-Encoding"); got != test.wantEncoding {
				t.Errorf("Content-Encoding = %q, want %q", got, test.wantEncoding)
			}
			if got := response.Header.Get("Content-Length"); got != test.wantLength {
				t.Errorf("Content-Length = %q, want %q", got, test.wantLength)
			}
		})
	}
}

func TestForwarderCancellationReachesUpstream(t *testing.T) {
	started := make(chan struct{})
	canceled := make(chan struct{})
	var upstreamFailureLogs atomic.Int32
	logger := log.New(logWriterFunc(func(value []byte) (int, error) {
		if strings.Contains(string(value), "upstream request failed") {
			upstreamFailureLogs.Add(1)
		}
		return len(value), nil
	}), "", 0)
	transport := startTLSServer(t, false, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
		close(canceled)
	}))
	front := startForwarderServer(t, newForwarder(transport, logger))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, front.URL+"/v1/messages", nil)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		response, err := front.Client().Do(request)
		if response != nil {
			response.Body.Close()
		}
		if err == nil {
			t.Error("request unexpectedly completed")
		}
		close(done)
	}()

	waitFor(t, started, "the upstream request to start")
	cancel()
	waitFor(t, canceled, "the upstream request context to be canceled")
	waitFor(t, done, "the downstream request to finish after cancellation")
	if got := upstreamFailureLogs.Load(); got != 0 {
		t.Fatalf("client cancellation produced %d upstream failure logs", got)
	}
}

func TestForwarderUpstreamFailureDoesNotExposeRequestData(t *testing.T) {
	const fakeKey = "fake-api-key-for-test"
	var logs strings.Builder
	logger := log.New(&logs, "", 0)
	transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		return nil, errors.New("failed for " + request.Header.Get("x-api-key") + " at " + request.URL.RawQuery)
	})
	request := httptest.NewRequest(http.MethodPost, "http://forwarder.test/v1/messages?token="+fakeKey, nil)
	request.RequestURI = "/v1/messages?token=" + fakeKey
	request.Header.Set("x-api-key", fakeKey)
	recorder := httptest.NewRecorder()
	newForwarder(transport, logger).ServeHTTP(recorder, request)

	if recorder.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusBadGateway)
	}
	const wantBody = "{\"error\":\"upstream request failed\"}\n"
	if recorder.Body.String() != wantBody {
		t.Fatalf("body = %q, want %q", recorder.Body.String(), wantBody)
	}
	if logs.String() != "upstream request failed\n" {
		t.Fatalf("unexpected log output %q", logs.String())
	}
}

func TestForwarderRejectsNonOriginRequestTargets(t *testing.T) {
	var calls atomic.Int32
	transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		calls.Add(1)
		return stubResponse(request, http.StatusOK, "ok"), nil
	})
	front := startForwarderServer(t, newForwarder(transport, discardLog))
	for _, test := range []struct {
		name       string
		method     string
		requestURI string
	}{
		{name: "asterisk", method: http.MethodOptions, requestURI: "*"},
		{name: "asterisk target", method: http.MethodGet, requestURI: "*"},
		{name: "absolute URI", method: http.MethodGet, requestURI: "https://example.test/v1/messages?key=secret"},
		{name: "authority target", method: http.MethodGet, requestURI: "example.test:443"},
		{name: "double slash", method: http.MethodGet, requestURI: "//example.test/v1/messages"},
		{name: "backslash", method: http.MethodGet, requestURI: "/v1/messages\\extra"},
		{name: "fragment", method: http.MethodGet, requestURI: "/v1/messages#fragment"},
		{name: "fragment after query", method: http.MethodGet, requestURI: "/v1/messages?stream=true#fragment"},
		{name: "fragment after percent", method: http.MethodGet, requestURI: "/v1/%61#fragment"},
		{name: "backslash after percent", method: http.MethodGet, requestURI: "/v1/%61\\more"},
		{name: "trailing percent", method: http.MethodPost, requestURI: "/v1/a%"},
		{name: "one hex digit", method: http.MethodPost, requestURI: "/v1/%a"},
		{name: "non-hex escape", method: http.MethodPost, requestURI: "/v1/abc%ss?x=1"},
		{name: "percent in query", method: http.MethodPost, requestURI: "/v1/b?x=%"},
		{name: "short escape in query", method: http.MethodPost, requestURI: "/v1/b?x=%2"},
		{name: "CONNECT authority", method: http.MethodConnect, requestURI: "api.anthropic.com:443"},
		{name: "CONNECT origin target", method: http.MethodConnect, requestURI: "/v1/messages"},
	} {
		t.Run(test.name, func(t *testing.T) {
			conn, err := net.DialTimeout("tcp", front.Listener.Addr().String(), 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(conn, test.method+" "+test.requestURI+" HTTP/1.1\r\nHost: forwarder.test\r\n\r\n"); err != nil {
				t.Fatal(err)
			}
			res, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if res.StatusCode != http.StatusBadRequest {
				t.Fatalf("status = %d, want %d", res.StatusCode, http.StatusBadRequest)
			}
		})
	}
	if got := calls.Load(); got != 0 {
		t.Fatalf("upstream calls = %d, want 0", got)
	}
}

func TestForwarderPreservesOriginFormTargets(t *testing.T) {
	for _, protocol := range []string{"http11", "http2"} {
		t.Run(protocol, func(t *testing.T) {
			transport := startTLSServer(t, protocol == "http2", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.WriteString(w, r.RequestURI)
			}))
			handler := newForwarder(transport, discardLog)
			for _, target := range []string{
				"/v1/[messages]",
				"/v1/{messages}",
				"/v1/messages|^\"",
				"/v1/%61%3fb?x[]=1",
				"/v1/{a}|^?a={b};c&name=é",
				"/v1/messages?",
			} {
				request := httptest.NewRequest(http.MethodGet, target, nil)
				recorder := httptest.NewRecorder()
				handler.ServeHTTP(recorder, request)
				if recorder.Code != http.StatusOK || recorder.Body.String() != target {
					t.Errorf("target %q: status %d, upstream received %q", target, recorder.Code, recorder.Body.String())
				}
			}
		})
	}
}

func TestPercentEscapesOnReusedConnection(t *testing.T) {
	const body = "payload %? /a% b"
	transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		got, err := io.ReadAll(r.Body)
		if err != nil || string(got) != body || r.Header.Get("Anthropic-Beta") != "abc%def" {
			t.Error("header or body changed")
		}
		return stubResponse(r, http.StatusOK, r.URL.RequestURI()), nil
	})
	front := startForwarderServer(t, newForwarder(transport, discardLog))
	conn, err := net.DialTimeout("tcp", front.Listener.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	for _, target := range []string{
		"/v1/%25?",
		"/v1/b?x=%2F;y=%7e",
		"/v1/" + strings.Repeat("x", 8192) + "%41", // spans multiple reads
		"/v1/messages",
	} {
		_, err := io.WriteString(conn, "POST "+target+" HTTP/1.1\r\nHost: test\r\n"+
			"Anthropic-Beta: abc%def\r\nContent-Length: "+strconv.Itoa(len(body))+"\r\n\r\n"+body)
		if err != nil {
			t.Fatal(err)
		}
		res, err := http.ReadResponse(reader, nil)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil || res.StatusCode != http.StatusOK || string(got) != target {
			t.Fatalf("target %q: status %d, received %q, err %v", target, res.StatusCode, got, err)
		}
	}
}

func TestForwarderStreamsLargeRequestBody(t *testing.T) {
	prefix := bytes.Repeat([]byte("p"), 4<<20)
	suffix := bytes.Repeat([]byte("s"), 4<<20)
	prefixRead := make(chan struct{})
	var received []byte
	transport := startTLSServer(t, false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		first := make([]byte, len(prefix))
		if _, err := io.ReadFull(r.Body, first); err != nil {
			t.Errorf("read request prefix: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		close(prefixRead)
		rest, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request suffix: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		received = append(first, rest...)
		w.WriteHeader(http.StatusNoContent)
	}))
	front := startForwarderServer(t, newForwarder(transport, discardLog))

	reader, writer := io.Pipe()
	writeErr := make(chan error, 1)
	go func() {
		if _, err := writer.Write(prefix); err != nil {
			writeErr <- err
			return
		}
		select {
		case <-prefixRead:
		case <-time.After(5 * time.Second):
			_ = writer.CloseWithError(errors.New("upstream did not receive request prefix"))
			writeErr <- errors.New("upstream did not receive request prefix")
			return
		}
		_, err := writer.Write(suffix)
		_ = writer.CloseWithError(err)
		writeErr <- err
	}()

	request, err := http.NewRequest(http.MethodPost, front.URL+"/v1/messages", reader)
	if err != nil {
		t.Fatal(err)
	}
	request.ContentLength = -1
	response, err := front.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", response.StatusCode, http.StatusNoContent)
	}
	if err := <-writeErr; err != nil {
		t.Fatal(err)
	}
	want := append(append([]byte(nil), prefix...), suffix...)
	if !bytes.Equal(received, want) {
		t.Fatalf("upstream received %d bytes, want %d unchanged bytes", len(received), len(want))
	}
}

func stubResponse(request *http.Request, status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Status:     strconv.Itoa(status) + " " + http.StatusText(status),
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    request,
	}
}

func waitFor[T any](t *testing.T, ch <-chan T, what string) (value T) {
	t.Helper()
	select {
	case value = <-ch:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
	return value
}

func gzipBytes(t *testing.T, input []byte) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := gzip.NewWriter(&buffer)
	if _, err := writer.Write(input); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func startForwarderServer(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(nil)
	server.Config = newServer(handler)
	server.Start()
	t.Cleanup(server.Close)
	return server
}

func startTLSServer(t *testing.T, enableHTTP2 bool, handler http.Handler) *http.Transport {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.EnableHTTP2 = enableHTTP2
	server.StartTLS()
	t.Cleanup(server.Close)

	clientTransport, ok := server.Client().Transport.(*http.Transport)
	if !ok {
		t.Fatal("httptest client transport is not *http.Transport")
	}
	transport := clientTransport.Clone()
	transport.TLSClientConfig.ServerName = "127.0.0.1"
	transport.ForceAttemptHTTP2 = enableHTTP2
	upstreamAddress := server.Listener.Addr().String()
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, upstreamAddress)
	}
	t.Cleanup(transport.CloseIdleConnections)
	return transport
}
