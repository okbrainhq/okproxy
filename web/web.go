// Package web holds the files of the app's page. There is no build step.
package web

import "embed"

//go:embed index.html app.css app.js view.js icon.svg vendor/okcore/*.css vendor/okcore/*.js
var Files embed.FS
