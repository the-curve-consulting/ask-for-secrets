// Package web embeds the browser page. The same bytes are served by the relay
// and compiled into the CLI, so the CLI can check that a remote relay is
// serving the markup and scripts it expects. Styling and logos may differ.
package web

import (
	"embed"
)

//go:embed static/*
var files embed.FS

type Asset struct {
	ContentType string
	Data        []byte
}

// Assets is everything the page is made of, with the neutral default look.
var Assets = map[string]Asset{
	"index.html":    load("index.html", "text/html; charset=utf-8"),
	"hpke.js":       load("hpke.js", "text/javascript; charset=utf-8"),
	"app.js":        load("app.js", "text/javascript; charset=utf-8"),
	"style.css":     load("style.css", "text/css; charset=utf-8"),
	"brand.css":     load("brand.css", "text/css; charset=utf-8"),
	"logo.svg":      load("logo.svg", "image/svg+xml"),
	"logo-dark.svg": load("logo-dark.svg", "image/svg+xml"),
	"favicon.svg":   load("favicon.svg", "image/svg+xml"),
}

// Core is what every relay must serve unchanged, and what the CLI checks.
var Core = []string{"index.html", "hpke.js", "app.js", "style.css"}

// Brand is what a relay operator may replace with files of their own.
var Brand = []string{"brand.css", "logo.svg", "logo-dark.svg", "favicon.svg"}

func load(name, ct string) Asset {
	b, err := files.ReadFile("static/" + name)
	if err != nil {
		panic(err)
	}
	return Asset{ContentType: ct, Data: b}
}
