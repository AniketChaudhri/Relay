package main

import (
	"fmt"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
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

func newProxy(target *url.URL, creds CredentialSource) *httputil.ReverseProxy {
	key, err := creds.Get("")
	if err != nil {
		key = ""
	}
	return &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Header.Del("Authorization")
			pr.Out.Header.Set("X-Api-Key", key)
			pr.Out.Header.Del("X-Goog-Api-Key")

		},
		FlushInterval: -1,
	}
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

	http.Handle("/", proxy)

	log.Fatal(http.ListenAndServe("127.0.0.1:8080", nil))
}
