package app

import (
	"errors"
	"os"

	"golang.org/x/sys/windows/registry"

	"espcrypt/internal/i18n"
	"espcrypt/internal/sealfile"
)

const classes = `Software\Classes\`

type menuEntry struct{ key, text, args, only string }

func fileMenu() []menuEntry {
	return []menuEntry{
		{classes + `*\shell\espcrypt`, "Encrypt with espcrypt", EncryptArg, `NOT System.FileExtension:="` + sealfile.Ext + `" AND NOT System.FileExtension:=".hc32" AND NOT System.FileExtension:=".vm32"`},
		{classes + `Directory\shell\espcrypt`, "Encrypt with espcrypt", EncryptArg, ""},
		{classes + `SystemFileAssociations\` + sealfile.Ext + `\shell\espcrypt`, "Decrypt with espcrypt", DecryptArg, ""},
	}
}

func setFileMenu(on bool) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	var failed error
	for _, e := range fileMenu() {
		if !on {
			for _, key := range []string{e.key + `\command`, e.key} {
				if err := registry.DeleteKey(registry.CURRENT_USER, key); err != nil && !errors.Is(err, registry.ErrNotExist) {
					failed = err
				}
			}
			continue
		}
		command := `"` + exe + `" ` + e.args + ` "%1"`
		// Player: the entry is there for any number of files, not only up to 15.
		for _, v := range [][3]string{{e.key, "MUIVerb", i18n.Text(e.text)}, {e.key, "Icon", `"` + exe + `",0`}, {e.key, "MultiSelectModel", "Player"}, {e.key, "AppliesTo", e.only}, {e.key + `\command`, "", command}} {
			if v[2] == "" {
				continue
			}
			if err := setText(v[0], v[1], v[2]); err != nil {
				return err
			}
		}
	}
	return failed
}

func setText(path, name, text string) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, path, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if now, _, err := k.GetStringValue(name); err == nil && now == text {
		return nil
	}
	return k.SetStringValue(name, text)
}
