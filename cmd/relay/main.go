package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"log/slog"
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
	}
}

func withLogging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		//	before
		rec := &record{}
		b := make([]byte, 4)
		rand.Read(b)
		id := hex.EncodeToString(b)
		rec.id = id
		rec.start = time.Now()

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

		slog.Info("Request received", "id", rec.id, "method", r.Method, "path", r.URL.Path)
		ctx := context.WithValue(r.Context(), ctxKey{}, rec)
		next.ServeHTTP(w, r.WithContext(ctx))

		//	after
		slog.Info("Request processed", "id", rec.id, "status", rec.status, "method", r.Method, "path", r.URL.Path, "model", rec.model, "bytes", rec.bytes, "ttfb", rec.firstByte.Sub(rec.start), "total", time.Since(rec.start))
	})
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

	proxy := newProxy(target, env)

	http.Handle("/", withLogging(proxy))

	log.Fatal(http.ListenAndServe("127.0.0.1:8080", nil))
}
