package public

import (
	"embed"
	"errors"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

//go:embed dist
var assets embed.FS

func Handler() http.Handler {
	files, err := fs.Sub(assets, "dist")
	if err != nil {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "dashboard assets are unavailable", http.StatusInternalServerError)
		})
	}

	fileServer := http.FileServer(http.FS(files))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		if name == "" || name == "." {
			name = "index.html"
		}

		if _, err := fs.Stat(files, name); err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				http.Error(w, "dashboard asset could not be read", http.StatusInternalServerError)
				return
			}
			if path.Ext(name) != "" {
				http.NotFound(w, r)
				return
			}
			name = "index.html"
		}

		if name == "index.html" {
			w.Header().Set("Cache-Control", "no-cache")
		}
		r = r.Clone(r.Context())
		r.URL.Path = "/" + name
		if name == "index.html" {
			r.URL.Path = "/"
		}
		fileServer.ServeHTTP(w, r)
	})
}
