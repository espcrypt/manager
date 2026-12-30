# The Chrome Web Store

Each release sends the extension to the Chrome Web Store by itself, when it changed since the version
that the store has. For that GitHub needs a key of Google, which you make once. Without it the release
skips this, and everything else goes on as always. It takes about ten minutes.

## Set it up once
You need the Google account that the extension is on the store with, with 2-Step Verification turned on.

1. Go to https://console.cloud.google.com and sign in. At the top, choose the list of projects, then
   "New project". Give it a name, such as `espcrypt-store`, create it, and choose it in that same list.
2. Type `Chrome Web Store API` in the search bar at the top, open it and click "Enable".
3. Go to "IAM & Admin", "Service Accounts", and click "Create service account". Give it a name, such as
   `release`, and click "Done". It needs no roles.
4. Click the new account in the list. Copy its email address; it ends with `.iam.gserviceaccount.com`.
5. On its tab "Keys", choose "Add key", "Create new key", "JSON", "Create". Your browser saves a file.
   Whoever has this file can change the extension in the store: give it to nobody.
6. Go to https://chrome.google.com/webstore/devconsole, open "Account", and add the email address of
   step 4 as the service account. Only one can be there.
7. In the same place, under "Publisher", "Settings", copy the "Publisher ID".
8. Go to the repository on GitHub, "Settings", "Secrets and variables", "Actions", and click
   "New repository secret". Make these two, with exactly these names:

   | Name | Secret |
   |---|---|
   | `CHROME_STORE_KEY` | Everything in the file of step 5. Open it with Notepad, select all, copy |
   | `CHROME_STORE_PUBLISHER` | The Publisher ID of step 7 |

9. Delete the file of step 5 from your downloads.

The next release does the rest. Google looks at each version first, which takes from some hours to some
days. After that every browser gets it by itself.

## See whether it worked
On GitHub, under "Actions", open the last "release". The message of "Chrome Web Store" is at the bottom:

- **version … went to the store:** done. Google looks at it now.
- **nothing changed since:** the store has the newest one already.
- **Google still looks at the version before this one:** a later release sends this one.
- **does not take CHROME_STORE_KEY**, or **not the whole JSON file:** do step 5 and 8 again.
- **the store answered 403:** the email address of step 6 or the Publisher ID is not right.
- **the store answered 400:** the text behind it says what is missing. Often it is an answer on the
  "Privacy" tab of the extension in the Developer Dashboard, which only you can give. Fill it in there
  and click "Submit for review".

It never stops a release: the app comes out whatever the store says.

## The version
The version in `manifest.json` goes up by hand with each change of the extension. A release puts its own
number behind it: 0.5.2 in release 0.0.162 is 0.5.2.162 in the store. The app compares the first three
numbers to see whether the extension in a browser is old.
