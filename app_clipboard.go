package main

import (
	"context"
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	goruntime "runtime"
	"strings"
	"time"
)

const macClipboard = `ObjC.import('AppKit')
function run(argv) {
  const board = argv.length ? $.NSPasteboard.pasteboardWithName(argv[0]) : $.NSPasteboard.generalPasteboard
  const options = $.NSDictionary.dictionaryWithObjectForKey($.NSNumber.numberWithBool(true), $.NSPasteboardURLReadingFileURLsOnlyKey)
  const urls = board.readObjectsForClassesOptions($.NSArray.arrayWithObject($.NSURL), options)
  const out = []
  if (urls && !urls.isNil()) for (let i = 0; i < urls.count; i++) out.push(ObjC.unwrap(urls.objectAtIndex(i).path))
  return JSON.stringify(out)
}`

func uriPaths(text string) []string {
	var out []string
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		if !strings.HasPrefix(l, "file://") {
			continue
		}
		if u, err := url.Parse(l); err == nil && u.Path != "" {
			out = append(out, u.Path)
		}
	}
	return out
}

func (a *App) ClipboardFiles() []string {
	ctx, cancel := context.WithTimeout(a.ctxOrBg(), 4*time.Second)
	defer cancel()
	var found []string
	switch goruntime.GOOS {
	case "darwin":
		if out, err := exec.CommandContext(ctx, "/usr/bin/osascript", "-l", "JavaScript", "-e", macClipboard).Output(); err == nil {
			_ = json.Unmarshal(out, &found)
		}
	case "windows":
		cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "[Console]::OutputEncoding=[Text.Encoding]::UTF8; Get-Clipboard -Format FileDropList | ForEach-Object { $_.FullName }")
		detach(cmd)
		if out, err := cmd.Output(); err == nil {
			for _, l := range strings.Split(string(out), "\n") {
				if l = strings.TrimSpace(strings.TrimPrefix(l, "\ufeff")); l != "" {
					found = append(found, l)
				}
			}
		}
	default:
		tools := [][]string{{"wl-paste", "--no-newline", "--type", "text/uri-list"}, {"xclip", "-selection", "clipboard", "-o", "-t", "text/uri-list"}}
		if os.Getenv("WAYLAND_DISPLAY") == "" {
			tools[0], tools[1] = tools[1], tools[0]
		}
		for _, t := range tools {
			if out, err := exec.CommandContext(ctx, t[0], t[1:]...).Output(); err == nil {
				if found = uriPaths(string(out)); len(found) > 0 {
					break
				}
			}
		}
	}
	keep := []string{}
	for _, p := range found {
		if _, err := os.Stat(p); err == nil {
			keep = append(keep, p)
		}
	}
	return keep
}
