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

			// Envoy passes an opaque query. ReverseProxy otherwise reparses
			// queries containing semicolons and drops affected parameters.
			request.Out.URL.RawQuery = request.In.URL.RawQuery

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
			if request.Context().Err() == context.Canceled || errors.Is(err, context.Canceled) {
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
		!strings.ContainsAny(target, "\\#")
}

func removeProxyHeaders(headers http.Header) {
	for name := range headers {
		lower := strings.ToLower(name)
		if strings.HasPrefix(lower, "x-forwarded-") || strings.HasPrefix(lower, "x-envoy-") {
			delete(headers, name)
		}
	}
}
