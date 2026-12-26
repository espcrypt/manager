# Port of the manager to Rust (remove this file before the merge)

Go source stays here until its Rust part is complete. `[x]` = ported and compiled,
`[t]` = also compared with the Go version, `[ ]` = to do.

core/src:
- [x] errors, util, serial, asn1, keys (rsa.go, ssh.go parsing)
- [x] board (internal/espcrypt)
- [ ] config (vault/configdir.go), http
- [ ] esp (internal/esp), firmware, passkey
- [ ] vault, slots, pwdb, veracrypt, sealfile, backup, sshagent, sshcert, statickeys
- [ ] certs, pgpkey, gitsign, espsign, pwimport, pwcheck, health, i18n, quickunlock
- [ ] app logic (internal/app), live vaults, server, vmachine, iscsi, nfs, away, web
- [ ] app: egui screens (frontend/src)
- [ ] cli + terminal UI
- [ ] installer, updater, workflows, native mac parts

Rules: English texts stay letter for letter the same (they are the i18n keys and
are matched on), same config folder and file formats, same release file names.
