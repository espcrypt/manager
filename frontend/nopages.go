//go:build !webui

// Package frontend holds the pages for espcrypt --web, after npm run build.
package frontend

import "io/fs"

// Pages is nil when they are not in this program: it was built without the tag
// webui, which needs the pages in dist.
func Pages() fs.FS { return nil }
