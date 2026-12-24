package i18n

import "golang.org/x/sys/windows"

func system() []string {
	list, _ := windows.GetUserPreferredUILanguages(windows.MUI_LANGUAGE_NAME)
	return list
}
