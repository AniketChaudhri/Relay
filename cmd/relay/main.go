package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"time"
)

type CredentialSource interface {
	Get(host string) (string, error)
}

type envSource struct {
	varName string
}

func (s envSource) Get(host string) (string, error) {
	cred := os.Getenv(s.varName)
	if cred != "" {
		return cred, nil
	}
	return "", fmt.Errorf("%s not set", s.varName)
}

type record struct {
	id        string
	start     time.Time
	model     string
	status    int
	bytes     int64
	firstByte time.Time
	traceID   string
}

type ctxKey struct{}

type countingBody struct {
	io.ReadCloser
	rec *record
}

func (c *countingBody) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)
	c.rec.bytes += int64(n)

	//if first time n>0, and it has not been set yet
	if n > 0 && c.rec.firstByte.IsZero() {
		c.rec.firstByte = time.Now()
	}
	return n, err
}

func newProxy(target *url.URL, creds CredentialSource) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			key, err := creds.Get(pr.Out.URL.Host)
			if err != nil {
				key = ""
				log.Printf("warning: could not get key for proxy %q: %v", pr.Out.URL.Host, err)
			}
			pr.Out.Header.Del("Authorization")
			pr.Out.Header.Del("X-Api-Key")
			pr.Out.Header.Del("X-Goog-Api-Key")
			pr.Out.Header.Set("X-Api-Key", key)
			if rec, ok := pr.In.Context().Value(ctxKey{}).(*record); ok {
				pr.Out.Header.Set("traceparent", "00-"+rec.traceID+"-"+randomHex(8)+"-01")
			}

		},
		FlushInterval: -1,
		ModifyResponse: func(r *http.Response) error {
			rec, ok := r.Request.Context().Value(ctxKey{}).(*record)
			if !ok {
				return nil
			}
			rec.status = r.StatusCode

			r.Body = &countingBody{
				ReadCloser: r.Body,
				rec:        rec,
			}

			return nil
		},
		Transport: &http.Transport{
			DialContext: (&net.Dialer{
				Timeout:   10 * time.Second, // how long to try connecting before giving up
				KeepAlive: 30 * time.Second, // check if idle connection is still alive every 30s
			}).DialContext,
			TLSHandshakeTimeout:   10 * time.Second, // Same as above, not applicable here since its http request
			ResponseHeaderTimeout: 0,                // No timeout, llm can take time to return value
			MaxIdleConns:          100,              // most unused connections ready for reuse so next requests skip connection setup
			MaxIdleConnsPerHost:   100,              // same, but for each upstream
			IdleConnTimeout:       90 * time.Second, // how long to keep those connections open
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			var id string
			if rec, ok := r.Context().Value(ctxKey{}).(*record); ok {
				rec.status = http.StatusBadGateway
				id = rec.id
			}
			slog.Error("upstream failed", "id", id, "err", err)
			http.Error(w, "relay: upstream unreachable", http.StatusBadGateway)
		},
	}
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, err := rand.Read(b)
	if err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func withLogging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		//	before
		rec := &record{}
		rec.id = randomHex(4)
		rec.start = time.Now()

		trace := r.Header.Get("traceparent")
		traceParts := strings.Split(trace, "-")
		if len(traceParts) == 4 && len(traceParts[1]) == 32 {
			rec.traceID = traceParts[1]
		} else {
			rec.traceID = randomHex(16)
		}

		var m struct {
			Model string `json:"model"`
		}
		parts := strings.Split(r.URL.Path, "/")
		//model is the piece after "model"
		for i, p := range parts {
			if p == "model" && i+1 < len(parts) {
				rec.model = parts[i+1]
			}
		}
		if rec.model == "" {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				log.Printf("error reading body: %v", err)
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			json.Unmarshal(body, &m)
			rec.model = m.Model
		}

		slog.Info("Request received", "id", rec.id, "method", r.Method, "path", r.URL.Path, "trace_id", rec.traceID)
		ctx := context.WithValue(r.Context(), ctxKey{}, rec)
		next.ServeHTTP(w, r.WithContext(ctx))

		//	after
		var ttfb time.Duration
		if !rec.firstByte.IsZero() {
			ttfb = rec.firstByte.Sub(rec.start)
		}
		slog.Info("Request processed", "id", rec.id, "status", rec.status, "method", r.Method, "path", r.URL.Path, "model", rec.model, "bytes", rec.bytes, "ttfb", ttfb, "total", time.Since(rec.start), "trace_id", rec.traceID)
	})
}

// checkProxyAuth reports whether a Proxy-Authorization header carries the
// right token. Every malformed or wrong header returns false at the first
// problem, so the check fails closed.
func checkProxyAuth(h, token string) bool {
	enc, ok := strings.CutPrefix(h, "Basic ")
	if !ok {
		return false // missing header, or a scheme other than Basic
	}
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return false // not valid base64
	}
	_, pass, ok := strings.Cut(string(raw), ":")
	if !ok {
		return false // no "user:password" separator
	}
	// Constant time, so response timing reveals nothing about the token.
	return subtle.ConstantTimeCompare([]byte(pass), []byte(token)) == 1
}

func handleConnect(w http.ResponseWriter, r *http.Request, token string) {
	if !checkProxyAuth(r.Header.Get("Proxy-Authorization"), token) {
		slog.Warn("proxy auth failed", "remote", r.RemoteAddr)
		w.Header().Set("Proxy-Authenticate", "Basic realm=\"relay\"")
		http.Error(w, "unauthorized", http.StatusProxyAuthRequired)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}
	conn, _, err := hj.Hijack()
	if err != nil {
		slog.Error("hijack failed", "err", err)
		return // after a failed Hijack, w may be unusable: just return
	}
	defer conn.Close()
	conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
}

func main() {
	target, err := url.Parse("http://127.0.0.1:9000")
	if err != nil {
		log.Fatal(err)
	}

	env := envSource{
		varName: "RELAY_API_KEY",
	}

	_, err = env.Get("")
	if err != nil {
		log.Fatal(err)
	}

	relayToken := envSource{varName: "RELAY_PROXY_TOKEN"}
	token, err := relayToken.Get("")
	if err != nil {
		log.Fatalf("relay proxy token: %v", err)
	}

	proxy := newProxy(target, env)
	logged := withLogging(proxy)
	root := func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			handleConnect(w, r, token)
			return
		}
		logged.ServeHTTP(w, r)
	}

	srv := &http.Server{
		Addr:              "127.0.0.1:8080",
		Handler:           http.HandlerFunc(root),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	log.Fatal(srv.ListenAndServe())
}
