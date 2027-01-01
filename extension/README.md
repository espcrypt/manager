# espcrypt browser extension

Passwords, one-time codes and passkeys from your espvault, in Chrome, Edge, Brave, Firefox and Safari.

## Install
In the espcrypt app: Settings, Browser extension, and "Add" next to your browser. The app does what it
can and says what is left to do there.

- **Chrome, Edge, Brave:** `chrome://extensions`, developer mode, "Load unpacked", and the folder the
  app opens. After an update of the app the extension sees the new files and starts again by itself.
  The one of the Chrome Web Store is renewed by the browser. Both wait until nobody uses the extension;
  the panel then says "A new version is ready". The settings of the app show which version each browser
  has. `STORE.md` tells how a release gets in the store.
- **Firefox** (140 or newer): load `manifest.json` from the folder the app opens at `about:debugging`.
  It is gone when Firefox closes: the normal Firefox only keeps extensions that Mozilla signed, and
  this one does not go to Mozilla. Firefox Developer Edition, Nightly and ESR can keep it: set
  `xpinstall.signatures.required` to `false` in `about:config`, and choose
  `espcrypt-extension-firefox.zip` of the release at `about:addons`, "Install Add-on From File". That
  Firefox then takes any other extension without a signature too.
- **Safari** (26 or newer, for macOS 14 and up): the extension is inside the app for macOS, so there is nothing to load.
  Turn it on in the settings of Safari, under Extensions. Without a certificate of Apple you first turn
  on "Allow unsigned extensions" under Developer, each time Safari was closed.

## One code, three browsers
The extension is written in Rust, in `webext`, and runs in the browser as WebAssembly: the background,
the panel, the full page and the hidden page for USB are one program. Make it first, for which Rust
needs the target `wasm32-unknown-unknown`:

    bash scripts/build-extension.sh

It goes in `pkg`, and then this folder is the one for Chrome and works as it is. `core/src/webext.rs`
makes the manifest for the others, and `webext/src/api.rs` has what a browser does in another way:

    cargo run -p espcrypt -- extension firefox out/extension-firefox

| | Chrome, Edge, Brave | Firefox | Safari |
|---|---|---|---|
| With the app | native messaging | native messaging | `native/safari`, in the app |
| Without the app, Wi-Fi | yes | yes | no |
| Without the app, USB (also to pair Wi-Fi) | yes | where it has Web Serial | no |
| Open the panel | `Ctrl+Shift+E` | `Alt+Shift+E` | `Command+Shift+E` |

## Use
- Click a login field: the accounts of that site are under it, also with the arrow keys and Enter.
  On a new account it offers a strong password and the email addresses you use most.
- The keys in the table open the panel; `Ctrl+Shift+F` (on a Mac `Command+Shift+L`, in Safari
  `Command+Shift+F`) fills the login or the one-time code of the page. The settings show the keys.
- The full page puts the accounts in order by name, by when you last used them or by when they last
  changed, shows one tag at a time, and copies a name, password or code from its row.
- After you typed a login it asks to save it, or to change the password it has. "Never here" leaves
  that site alone; the settings have the list.
- "Change password" with an account (here, or in the app) opens the page of the site for it and makes a
  new password there in one go. It is on the espvault before the site gets it, and takes the place of
  the old one once the site took it; the old one stays as "Previous password". When a site does not
  say whether it did, espcrypt asks. Signing in and, on some sites, the last click are yours.
- What you copy is taken off the clipboard after 30 seconds, by the app. Without the app it stays there.

## Two ways to connect
The app always goes first when it is on this computer: it is started when it does not run, and the
extension never takes the USB port or Wi-Fi session from it.

- With the espcrypt app: the extension talks to the app (native messaging). The app unlocks the
  espvault (fingerprint or passphrase), and nothing is kept in the browser. It asks once whether the
  extension may; after that it always may, until you take it back in the settings of the app. The
  extension shows which espvault is connected, over what, and whether it is locked. You lock and unlock
  it there, with Windows Hello, Touch ID or your passphrase.
- Without the app: the extension talks to the espvault itself, over USB (Web Serial) or over
  Wi-Fi (WebSocket with the same encrypted session as the app). You type the passphrase in the
  extension. Unlocked data stays in memory only, for the minutes set in the settings.

The background of the extension keeps the one connection for the panel, the full page and all
websites. A website gets the names for its own address, and a password only when you choose the
account. A login that was just typed waits two minutes in memory for "Save", and is of its tab: many
sites log in at one address and go on at another.

## Passkeys
When a website makes a passkey or asks for one, espcrypt asks first, in a card over the page. "Another
way" leaves it to the browser. A passkey is made on the espvault and never comes in the browser: only
the answer for that one website does. It goes over the connection there is, so also over Wi-Fi and Bluetooth. You
confirm with BOOT, or not when you turned that off for passkeys in the app. The same passkey works as
a security key over USB, in a browser without this extension.

When the espvault takes long, is away, or something goes wrong, the card says so, with "Try again" and
"Another way". That is only in a browser that has seen an espvault with passkeys before. When there is
no passkey for a site the browser goes on by itself; a short note says so once for each site.

It needs an espvault with an ESP32-S3 and firmware 0.1.82 or newer that is unlocked. Left to the
browser are: a page inside another website, keys that a site makes out of a passkey (`prf`), and a site
that does not take ES256. `page.js` is in the website itself and knows nothing, `passkeys.js` asks,
and the background makes the answer, with the address of the site as the browser gives it.

`content.js`, `passkeys.js` and `page.js` are the scripts in a website. Those stay JavaScript, because
every page that is opened gets them: they are small and there at once. `background.js` and `start.js`
only start the program in Rust. `webext/src/ui` has the panel (`panel.rs`), the full page (`page.rs`)
and what they share, in the look of the app (`ui.css`).

Wi-Fi without the app is paired once over USB with a BOOT press. It needs firmware with the
WebSocket layer and the password store (`pw_*` commands).

## Format
The password store is one object inside the encrypted container of the espvault: a string table
(every email, username or password is stored once) coded with a canonical Huffman code, and the
accounts as indexes into it. The app and
the extension have the same code for it, in `shared/src/passwords`.
