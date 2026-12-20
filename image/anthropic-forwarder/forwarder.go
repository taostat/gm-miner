package main

import (
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"strings"
)

const upstreamHost = "api.anthropic.com"

var discardLog = log.New(io.Discard, "", 0)

func newForwarder(transport http.RoundTripper, logger *log.Logger) http.Handler {
	proxy := &httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(request *httputil.ProxyRequest) {
			request.Out.URL.Scheme = "https"
			request.Out.URL.Host = upstreamHost
			request.Out.Host = upstreamHost

			// Use the validated origin-form path verbatim. EscapedPath would
			// encode bytes such as braces even with RawPath set. Restore the
			// query too, since ReverseProxy can drop semicolon parameters.
			path, query, hasQuery := strings.Cut(request.In.RequestURI, "?")
			request.Out.URL.Opaque = path
			request.Out.URL.RawQuery = query
			request.Out.URL.ForceQuery = hasQuery && query == ""

			// Transport rebuilds Trailer from the separate request field
			// even after ReverseProxy has stripped the hop-by-hop header.
			request.Out.Trailer = nil
			// ReverseProxy can reinsert these for trailers and protocol upgrades.
			request.Out.Header.Del("Te")
			request.Out.Header.Del("Connection")
			request.Out.Header.Del("Upgrade")
			removeProxyHeaders(request.Out.Header)
			request.Out.Header.Del("x-request-id")
		},
		FlushInterval: -1,
		ErrorLog:      discardLog,
		ErrorHandler: func(w http.ResponseWriter, request *http.Request, err error) {
			if errors.Is(request.Context().Err(), context.Canceled) {
				return
			}
			logger.Print("upstream request failed")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = io.WriteString(w, `{"error":"upstream request failed"}`+"\n")
		},
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !validRequestTarget(r.Method, r.RequestURI) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":"invalid request target"}`+"\n")
			return
		}
		proxy.ServeHTTP(w, r)
	})
}

func validRequestTarget(method, target string) bool {
	return method != http.MethodConnect &&
		strings.HasPrefix(target, "/") &&
		!strings.HasPrefix(target, "//") &&
		!strings.ContainsAny(target, "\\#") &&
		validPercentEscapes(target)
}

// RFC 3986 allows % only as the start of a two-hex-digit escape.
func validPercentEscapes(target string) bool {
	for i := 0; i < len(target); i++ {
		if target[i] != '%' {
			continue
		}
		if i+2 >= len(target) || !isHex(target[i+1]) || !isHex(target[i+2]) {
			return false
		}
		i += 2
	}
	return true
}

func isHex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

func removeProxyHeaders(headers http.Header) {
	for name := range headers {
		lower := strings.ToLower(name)
		if strings.HasPrefix(lower, "x-forwarded-") || strings.HasPrefix(lower, "x-envoy-") {
			delete(headers, name)
		}
	}
}
