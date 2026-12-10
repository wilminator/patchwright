// Package web embeds the built UI so the Go server can serve it.
package web

import "embed"

//go:embed all:dist
var Dist embed.FS
