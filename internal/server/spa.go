package server

import (
	"errors"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

// spaHandler serves the React single-page app embedded in the binary.
//
// A single-page app has one real HTML page (index.html); the browser-side
// router draws /servers/12, /deployments and so on. If the user reloads on
// /servers/12, the browser asks us for that path, which is not a file, so
// we answer with index.html and let the app route. Paths under /api/ never
// reach here (they get JSON 404s), so a typo in an API URL is not
// "successfully" answered with HTML.
//
// Caching: Vite puts a content hash in every file name under /assets/, so
// those files never change and can be cached for a year. index.html must
// not be cached, or users would keep loading an old app after an upgrade.
func spaHandler(dist fs.FS) http.Handler {
	fileServer := http.FileServer(http.FS(dist))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		if name != "" && name != "index.html" {
			if st, err := fs.Stat(dist, name); err == nil && !st.IsDir() {
				if strings.HasPrefix(name, "assets/") {
					w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
				} else {
					w.Header().Set("Cache-Control", "no-cache")
				}
				fileServer.ServeHTTP(w, r)
				return
			}
			if strings.HasPrefix(name, "assets/") {
				// A missing hashed asset is a real 404 (usually an old
				// index.html still open in a tab), not an app route.
				http.NotFound(w, r)
				return
			}
		}
		index, err := fs.ReadFile(dist, "index.html")
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				// `go build` without `npm run build` first: keep the API
				// usable and say what is missing.
				http.Error(w, "Patchwright web UI is not built into this binary (run `npm ci && npm run build` in web/, then rebuild). The API is at /api/v1.", http.StatusServiceUnavailable)
				return
			}
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		if r.Method == http.MethodHead {
			return
		}
		_, _ = w.Write(index)
	})
}
