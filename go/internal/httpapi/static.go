package httpapi

import (
	"compress/gzip"
	"io"
	"mime"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"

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
	if strings.Contains(r.URL.Path, "\x00") {
		WriteError(w, errNotFoundResource())
		return
	}
	dirRoot, err := os.OpenRoot(s.Config.WebDir)
	if err != nil {
		WriteError(w, errNotFoundResource())
		return
	}
	defer dirRoot.Close()

	clean := path.Clean("/" + r.URL.Path)
	rel := strings.TrimPrefix(clean, "/")
	if rel != "" && !strings.HasPrefix(rel, "..") && !strings.Contains(rel, "\\") {
		if f, err := dirRoot.Open(rel); err == nil {
			info, statErr := f.Stat()
			if statErr == nil && info.Mode().IsRegular() {
				serveOpenStaticFile(w, r, f, rel, info, "public, max-age=3600")
				return
			}
			_ = f.Close()
		}
	}
	if path.Ext(r.URL.Path) == "" && acceptsHTML(r) {
		if f, err := dirRoot.Open("index.html"); err == nil {
			info, statErr := f.Stat()
			if statErr == nil && info.Mode().IsRegular() {
				serveOpenStaticFile(w, r, f, "index.html", info, "no-cache")
				return
			}
			_ = f.Close()
		}
	}
	WriteError(w, errNotFoundResource())
}

func errNotFoundResource() error {
	return model.NewAppError(404, "NOT_FOUND", "资源不存在。")
}

var gzipWriterPool = sync.Pool{
	New: func() any {
		w, _ := gzip.NewWriterLevel(io.Discard, gzip.DefaultCompression)
		return w
	},
}

func isCompressibleStatic(file string) bool {
	switch strings.ToLower(filepath.Ext(file)) {
	case ".js", ".mjs", ".css", ".html", ".htm", ".svg", ".json", ".map", ".webmanifest":
		return true
	default:
		return false
	}
}

func acceptsGzip(r *http.Request) bool {
	return strings.Contains(strings.ToLower(r.Header.Get("Accept-Encoding")), "gzip")
}

func serveOpenStaticFile(w http.ResponseWriter, r *http.Request, f *os.File, name string, info os.FileInfo, cacheControl string) {
	defer f.Close()
	w.Header().Set("Content-Type", mimeForFile(name))
	if cacheControl != "" {
		w.Header().Set("Cache-Control", cacheControl)
	}
	if r.Method == http.MethodGet && r.Header.Get("Range") == "" && info.Size() >= 1024 && isCompressibleStatic(name) && acceptsGzip(r) {
		w.Header().Add("Vary", "Accept-Encoding")
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Last-Modified", info.ModTime().UTC().Format(http.TimeFormat))
		gz := gzipWriterPool.Get().(*gzip.Writer)
		gz.Reset(w)
		defer func() {
			_ = gz.Close()
			gz.Reset(io.Discard)
			gzipWriterPool.Put(gz)
		}()
		_, _ = io.Copy(gz, f)
		return
	}
	http.ServeContent(w, r, info.Name(), info.ModTime().UTC(), f)
}
