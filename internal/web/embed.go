package web

import (
	"embed"
	"io/fs"
	"net/http"
)

//go:embed all:dist
var assets embed.FS

// Handler serves the embedded GateOS Web UI.
func Handler() http.Handler {
	sub, _ := fs.Sub(assets, "dist")
	return http.FileServer(http.FS(sub))
}
