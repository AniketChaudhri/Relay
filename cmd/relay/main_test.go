package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

type fixedSource struct {
	key string
}

func (f fixedSource) Get(host string) (string, error) {
	return f.key, nil
}

func TestStripAndInject(t *testing.T) {

	cases := []struct {
		name    string
		headers map[string]string
	}{
		{"Leaked x-api-key", map[string]string{"X-Api-Key": "leaked"}},
		{"stale bearer", map[string]string{"Authorization": "Bearer stale"}},
		{"Leaked api key and stale bearer", map[string]string{"X-Api-Key": "stale", "Authorization": "Bearer stale"}},
		{"No key", map[string]string{}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotKey, gotAuth string

			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotKey = r.Header.Get("X-Api-Key")
				gotAuth = r.Header.Get("Authorization")
			}))
			defer upstream.Close()

			upstreamURL, err := url.Parse(upstream.URL)
			if err != nil {
				t.Fatal(err)
			}

			req := httptest.NewRequest("POST", "/v1/messages", nil)
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			rec := httptest.NewRecorder()

			env := fixedSource{key: "real-key"}

			proxy := newProxy(upstreamURL, env)
			proxy.ServeHTTP(rec, req)

			if gotKey != "real-key" {
				t.Errorf("X-api-key = %q, want %q", gotKey, "real-key")
			}

			if gotAuth != "" {
				t.Errorf("Authorization = %q, want %q", gotAuth, "")
			}
		})
	}

}
