package main

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// A client configured like Claude Code under devai (HTTPS_PROXY + trusted CA)
// talks HTTPS through relay's CONNECT tunnel to a fake upstream.
func TestConnectTunnelEndToEnd(t *testing.T) {
	// Fake upstream: records what relay forwarded, replies with one SSE event.
	var gotKey, gotTrace string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey = r.Header.Get("X-Api-Key")
		gotTrace = r.Header.Get("traceparent")
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "event: message_stop\ndata: {}\n\n")
	}))
	defer upstream.Close()
	target, _ := url.Parse(upstream.URL)

	ca, err := newCA()
	if err != nil {
		t.Fatal(err)
	}
	logged := withLogging(newProxy(target, fixedSource{key: "real-key"}))
	relay := httptest.NewServer(newRoot("lab-token", ca, logged))
	defer relay.Close()

	// client builds a Go HTTP client that uses relay as its proxy and
	// trusts only relay's CA, the same setup as curl --proxy ... --cacert.
	client := func(token string) *http.Client {
		proxyURL, _ := url.Parse(relay.URL)
		proxyURL.User = url.UserPassword("relay", token)
		roots := x509.NewCertPool()
		roots.AddCert(ca.cert)
		return &http.Client{Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{RootCAs: roots},
		}}
	}

	t.Run("right token streams through", func(t *testing.T) {
		resp, err := client("lab-token").Post("https://localhost:9443/v1/messages", "application/json",
			strings.NewReader(`{"model":"claude-x"}`))
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()

		if resp.StatusCode != 200 || !strings.Contains(string(body), "message_stop") {
			t.Errorf("got %d %q, want 200 with the SSE event", resp.StatusCode, body)
		}
		if gotKey != "real-key" {
			t.Errorf("upstream saw X-Api-Key=%q, want real-key", gotKey)
		}
		if !strings.HasPrefix(gotTrace, "00-") {
			t.Errorf("upstream saw traceparent=%q, want one injected", gotTrace)
		}
	})

	t.Run("wrong token is refused", func(t *testing.T) {
		_, err := client("WRONG").Get("https://localhost:9443/v1/messages")
		if err == nil || !strings.Contains(err.Error(), "Proxy Authentication Required") {
			t.Errorf("got err=%v, want a 407 Proxy Authentication Required", err)
		}
	})
}
