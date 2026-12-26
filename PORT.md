# Port of the manager to Rust (remove this file before the merge)

Go source stays here until its Rust part is complete. `[x]` = ported and compiled,
`[t]` = also compared with the Go version, `[ ]` = to do.

core/src:
- [x] errors, util, serial, asn1, keys (rsa.go, ssh.go parsing)
- [x] board (internal/espcrypt)
- [t] config (vault/configdir.go), http
- [t] esp (internal/esp), firmware, passkey
- [t] vault, slots, pwdb, veracrypt, sealfile, backup, sshagent, sshcert, statickeys
- [t] certs, pgpkey, gitsign, espsign, pwimport, pwcheck, health, i18n, quickunlock
- [t] server, iscsi, nfs
- [t] machine (internal/vmachine); moving between a drive here and a server not tried, and nothing on macOS/Linux
- [ ] away, web, app logic (internal/app)
- [ ] app: egui screens (frontend/src)
- [ ] cli + terminal UI
- [ ] installer, updater, workflows, native mac parts

Rules: English texts stay letter for letter the same (they are the i18n keys and
are matched on), same config folder and file formats, same release file names.

## App logic: how it is set up (started, not in lib.rs yet)

`core/src/app/front.rs` is written but not compiled: `mod.rs` with `App` does not exist yet.

- `App` (in an Arc) holds what were globals in Go: remembered passphrases, boards held
  locked, known boards, silent boards, boards in their recovery, boards being unlocked.
- The screens call its methods straight, on threads of their own. No JSON layer.
- `Front` is what shows the pages; `Event` is what they may have to show.
- `settings.json` keeps the same names and defaults as in Go.
- The UI goes in a crate of its own, for the app (eframe) and for `espcrypt --web`,
  which draws on the server and sends the shapes to a small page in the browser.
- Order: mod.rs (settings, log, progress, status), boards (espvault, autoconnect,
  knownboards, unlocking, stayunlocked, devicelock, reset), wireless, harden, led, agent,
  ssh, passkey, mirror, away, vault, esp; then the rest of internal/app.
