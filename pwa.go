package main

import (
	"crypto/sha256"
	"embed"
	"fmt"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

//go:embed web/*
var pwaFiles embed.FS

var pwaTypes = map[string]string{
	".css":         "text/css; charset=utf-8",
	".js":          "text/javascript; charset=utf-8",
	".png":         "image/png",
	".webmanifest": "application/manifest+json",
}

var serviceWorker = buildServiceWorker()

func buildServiceWorker() string {
	hash := sha256.New()
	hash.Write([]byte(authorizationTemplate.Tree.Root.String()))
	entries, err := fs.ReadDir(pwaFiles, "web")
	if err != nil {
		panic(err)
	}
	for _, entry := range entries {
		data, err := pwaFiles.ReadFile("web/" + entry.Name())
		if err != nil {
			panic(err)
		}
		hash.Write([]byte(entry.Name()))
		hash.Write(data)
	}
	worker, err := pwaFiles.ReadFile("web/sw.js")
	if err != nil {
		panic(err)
	}
	return strings.Replace(string(worker), "__ASSET_VERSION__", fmt.Sprintf("%x", hash.Sum(nil)), 1)
}

func servePWA(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	switch r.URL.Path {
	case "/sw.js":
		w.Header().Set("Content-Type", pwaTypes[".js"])
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(serviceWorker))
		}
	case "/pwa/offline":
		if r.Method == http.MethodHead {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Security-Policy", pageCSP)
			return
		}
		renderAuthorizationPage(w, authorizationPage{Offline: true})
	default:
		name := strings.TrimPrefix(r.URL.Path, "/pwa/")
		contentType := pwaTypes[path.Ext(name)]
		if strings.Contains(name, "/") || name == "sw.js" || contentType == "" {
			http.NotFound(w, r)
			return
		}
		data, err := pwaFiles.ReadFile("web/" + name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", contentType)
		if r.Method == http.MethodGet {
			_, _ = w.Write(data)
		}
	}
}
