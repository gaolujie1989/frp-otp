package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestPWAResources(t *testing.T) {
	s := testServer(t)
	for _, tc := range []struct {
		path, contentType string
	}{
		{"/pwa/manifest.webmanifest", "application/manifest+json"},
		{"/pwa/icon-192.png", "image/png"},
		{"/pwa/icon-512.png", "image/png"},
		{"/pwa/offline", "text/html; charset=utf-8"},
		{"/pwa/page.css", "text/css; charset=utf-8"},
		{"/pwa/theme.js", "text/javascript; charset=utf-8"},
		{"/pwa/page.js", "text/javascript; charset=utf-8"},
		{"/pwa/totp.js", "text/javascript; charset=utf-8"},
		{"/pwa/jsqr.min.js", "text/javascript; charset=utf-8"},
		{"/pwa/qr-import.js", "text/javascript; charset=utf-8"},
		{"/sw.js", "text/javascript; charset=utf-8"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			w := perform(s, http.MethodGet, tc.path, "198.51.100.1:1234", "", "")
			if w.Code != http.StatusOK || w.Header().Get("Content-Type") != tc.contentType || w.Body.Len() == 0 {
				t.Fatalf("GET: status=%d, content-type=%q, bytes=%d", w.Code, w.Header().Get("Content-Type"), w.Body.Len())
			}
			w = perform(s, http.MethodHead, tc.path, "198.51.100.1:1234", "", "")
			if w.Code != http.StatusOK || w.Header().Get("Content-Type") != tc.contentType || w.Body.Len() != 0 {
				t.Fatalf("HEAD: status=%d, content-type=%q, bytes=%d", w.Code, w.Header().Get("Content-Type"), w.Body.Len())
			}
			w = perform(s, http.MethodPost, tc.path, "198.51.100.1:1234", "", "")
			if w.Code != http.StatusMethodNotAllowed {
				t.Fatalf("POST: status=%d", w.Code)
			}
		})
	}

	w := perform(s, http.MethodGet, "/pwa/manifest.webmanifest", "198.51.100.1:1234", "", "")
	var manifest struct {
		StartURL string `json:"start_url"`
		Display  string `json:"display"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &manifest); err != nil || manifest.StartURL != "/" || manifest.Display != "standalone" {
		t.Fatalf("invalid PWA manifest: %v, %+v", err, manifest)
	}

	w = perform(s, http.MethodGet, "/", "198.51.100.1:1234", "", "")
	if strings.Contains(w.Body.String(), "<form") || !strings.Contains(w.Body.String(), `id="submit-authorization" type="button"`) ||
		!strings.Contains(w.Header().Get("Content-Security-Policy"), "connect-src 'self'") {
		t.Fatal("online page must allow same-origin fetch and use a button without form navigation")
	}

	w = perform(s, http.MethodGet, "/pwa/offline", "198.51.100.1:1234", "", "")
	if !strings.Contains(w.Body.String(), `id="submit-authorization" type="button" disabled`) ||
		strings.Contains(w.Body.String(), s.cfg.Secret) || w.Header().Get("Content-Security-Policy") != pageCSP {
		t.Fatal("offline page must use the page CSP, omit the secret, and disable authorization")
	}

	w = perform(s, http.MethodGet, "/sw.js", "198.51.100.1:1234", "", "")
	if strings.Contains(w.Body.String(), "__ASSET_VERSION__") {
		t.Fatal("service worker cache was not versioned")
	}
	if !strings.Contains(w.Body.String(), "'/pwa/theme.js'") {
		t.Fatal("appearance selection must be available offline")
	}
	if !strings.Contains(w.Body.String(), "'/pwa/jsqr.min.js'") || !strings.Contains(w.Body.String(), "'/pwa/qr-import.js'") {
		t.Fatal("scanner scripts must be available offline")
	}
}
