package httpapi

import (
	"mime"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"

	"vantage/internal/model"
)

var staticMIME = map[string]string{
	".html":        "text/html; charset=utf-8",
	".htm":         "text/html; charset=utf-8",
	".js":          "text/javascript; charset=utf-8",
	".mjs":         "text/javascript; charset=utf-8",
	".css":         "text/css; charset=utf-8",
	".json":        "application/json; charset=utf-8",
	".map":         "application/json; charset=utf-8",
	".svg":         "image/svg+xml",
	".png":         "image/png",
	".jpg":         "image/jpeg",
	".jpeg":        "image/jpeg",
	".gif":         "image/gif",
	".webp":        "image/webp",
	".ico":         "image/x-icon",
	".woff":        "font/woff",
	".woff2":       "font/woff2",
	".ttf":         "font/ttf",
	".otf":         "font/otf",
	".eot":         "application/vnd.ms-fontobject",
	".txt":         "text/plain; charset=utf-8",
	".xml":         "application/xml; charset=utf-8",
	".wasm":        "application/wasm",
	".webmanifest": "application/manifest+json",
	".pdf":         "application/pdf",
}

func mimeForFile(name string) string {
	ext := strings.ToLower(filepath.Ext(name))
	if v, ok := staticMIME[ext]; ok {
		return v
	}
	if v := mime.TypeByExtension(ext); v != "" {
		return v
	}
	return "application/octet-stream"
}

func acceptsHTML(r *http.Request) bool {
	return strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/html")
}

// serveStatic hosts the built React SPA from Config.WebDir. Existing files are served with a
// one-hour cache; extensionless HTML navigations fall back to index.html with no-cache.
func (s *Server) serveStatic(w http.ResponseWriter, r *http.Request) {
	root := s.Config.WebDir
	indexFile := filepath.Join(root, "index.html")
	clean := path.Clean("/" + r.URL.Path)
	if strings.Contains(r.URL.Path, "\x00") {
		WriteError(w, errNotFoundResource())
		return
	}
	rel := strings.TrimPrefix(clean, "/")
	var candidate string
	if rel == "" {
		candidate = root
	} else {
		candidate = filepath.Join(root, filepath.FromSlash(rel))
	}
	absRoot, _ := filepath.Abs(root)
	absCandidate, _ := filepath.Abs(candidate)
	if absCandidate != absRoot && !strings.HasPrefix(absCandidate, absRoot+string(filepath.Separator)) {
		WriteError(w, errNotFoundResource())
		return
	}
	if info, err := os.Stat(absCandidate); err == nil && info.Mode().IsRegular() {
		serveStaticFile(w, r, absCandidate, info, "public, max-age=3600")
		return
	}
	if path.Ext(r.URL.Path) == "" && acceptsHTML(r) {
		if info, err := os.Stat(indexFile); err == nil && info.Mode().IsRegular() {
			w.Header().Set("Cache-Control", "no-cache")
			serveStaticFile(w, r, indexFile, info, "no-cache")
			return
		}
	}
	WriteError(w, errNotFoundResource())
}

func errNotFoundResource() error {
	return model.NewAppError(404, "NOT_FOUND", "资源不存在。")
}

func serveStaticFile(w http.ResponseWriter, r *http.Request, file string, info os.FileInfo, cacheControl string) {
	f, err := os.Open(file)
	if err != nil {
		WriteError(w, errNotFoundResource())
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", mimeForFile(file))
	if cacheControl != "" {
		w.Header().Set("Cache-Control", cacheControl)
	}
	http.ServeContent(w, r, info.Name(), info.ModTime().UTC(), f)
}
