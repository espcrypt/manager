# espcrypt browser extension

Passwords, one-time codes and passkeys from your espvault, in Chrome, Edge or Brave.

## Install
Open `chrome://extensions`, turn on developer mode, choose "Load unpacked" and pick this folder
(the espcrypt app writes it for you: Settings, Browser extension, Install the extension).

## Two ways to connect
The app always goes first when it is on this computer: it is started when it does not run, and the
extension never takes the USB port or Wi-Fi session from it.

- With the espcrypt app: the extension talks to the app (native messaging). The app unlocks the
  espvault (fingerprint or passphrase), asks you to allow the extension for 15 minutes, and
  nothing is kept in the browser.
- Without the app: the extension talks to the espvault itself, over USB (Web Serial) or over
  Wi-Fi (WebSocket with the same encrypted session as the app). You type the passphrase in the
  extension. Unlocked data stays in memory only, for the minutes set in the settings.

The background of the extension keeps the one connection for the panel, the full page and all
websites. A website gets the names for its own address, and a password only when you choose the
account. A login that was just typed waits two minutes in memory for "Save".

Wi-Fi without the app is paired once over USB with a BOOT press. It needs firmware with the
WebSocket layer and the password store (`pw_*` commands).

## Format
The password store is one object inside the encrypted container of the espvault: a string table
(every email, username or password is stored once) coded with a canonical Huffman code, and the
accounts as indexes into it. `lib/codec.js` and `internal/pwdb` (Go) read and write the same bytes.
