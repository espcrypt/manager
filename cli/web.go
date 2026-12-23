package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"espcrypt/frontend"
	"espcrypt/internal/web"
)

// webCmd shows the pages of the app in a browser until Ctrl+C.
func webCmd(a []string) error {
	if len(a) > 1 {
		return errors.New("usage: espcrypt --web [port | address:port]")
	}
	addr, err := web.Address(arg(a, 0))
	if err != nil {
		return err
	}
	pages := frontend.Pages()
	if pages == nil {
		return errors.New("this espcrypt was built without its pages: run npm ci and npm run build in frontend, then go build -tags webui ./cli")
	}
	if appRunning() {
		return errors.New("the espcrypt app is running and has the boards and the settings: quit it first (also in the tray), or use its own window")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	err = web.Run(ctx, web.Options{Pages: pages, Addr: addr, Version: version, Ready: func(links []string, fingerprint string) {
		fmt.Println("espcrypt runs in the browser. Open this link; the key in it is new at every start:")
		fmt.Println()
		for _, l := range links {
			fmt.Println("  " + l)
		}
		fmt.Println()
		if fingerprint != "" {
			fmt.Println("Careful: other people on this network can reach this address. Give the link to nobody:")
			fmt.Println("who has it controls your vaults and passwords.")
			fmt.Println()
			fmt.Println("The browser warns once, because espcrypt made the certificate itself. Compare its")
			fmt.Println("SHA-256 fingerprint before you go on:")
			fmt.Println()
			fmt.Println("  " + fingerprint)
			fmt.Println()
		}
		fmt.Println("Ctrl+C locks everything and stops.")
	}})
	if err == nil {
		fmt.Println("Locked and stopped.")
	}
	return err
}
