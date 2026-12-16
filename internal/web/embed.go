package web

import (
	"embed"
	"io/fs"
)

//go:embed static
var raw embed.FS

// Static is the embedded UI (index.html, app.js, app.css, assets/*).
var Static fs.FS

func init() {
	sub, err := fs.Sub(raw, "static")
	if err != nil {
		panic(err)
	}
	Static = sub
}
