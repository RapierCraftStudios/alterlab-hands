# The local login store (format `hands-logins-v1`)

**Not released.** The store is off unless `HANDS_LOCAL_STORE=1` is set, and it must have an outside review first. Bitwarden stays the default. macOS and Linux only: on Windows the keychain library lets the key roam to other computers ([keyring-node #166](https://github.com/Brooooooklyn/keyring-node/issues/166)).

The code is `src/store.mjs` (format and file), `src/store-lock.mjs` (one writer at a time, and which files are trusted), `src/device-key.mjs` (where keys live) and `src/keychain-helper.mjs` (one keychain call). None of the four is in the npm package, nor is the keychain library. `src/logins.mjs` loads them only when the store is switched on, and stops with an error if they are missing. What a review found, and where each point was fixed: [login-store/fixes.md](login-store/fixes.md). Test values are in `test/vectors/login-store-v1.json`.

## Commands

| Command | What it does |
|---|---|
| `hands login store keychain` | Makes the store. The system keychain holds its key |
| `hands login store passphrase` | The same, opened with a passphrase (Linux) |
| `hands login store both` | Needs the keychain and the passphrase (Linux) |
| `hands login add NAME --to local --site URL` | You type the login in the terminal |
| `hands login move NAME --to local` | Copies a login in from Bitwarden or another place |
| `hands login move NAME --to previous` | Goes back to where it came from |
| `hands login refresh NAME` | Reads it again after a password change |
| `hands login confirm NAME` | Shows a login from the old list (`credentials.json`) and takes it into the store |
| `hands login unlock local`, `hands login lock` | Opens it for 8 hours, or closes it |
| `hands login pause NAME` | Stops its use. Exit code 1 if the pause is not in the proven file yet |

`lock` ends with exit code 1 if the store is not closed, if a remainder of its key may be left in memory, or if the store opens with the system keychain, which Hands cannot lock.

`confirm` shows every value of the entry whole. Signs that are not plain ASCII are shown as their number (`\u202e`), so that nothing can hide or look like something else.

Making the store, adding, moving, confirming, pausing, resuming, removing, unlocking and locking are written to the receipts, also when they fail. No value is.

All but `lock`, `pause` and `list` need a terminal. That is a hurdle, not a proof: a program running as the user can make a terminal of its own. None is offered to the AI tool.

A random passphrase is written to the terminal itself (`/dev/tty`), never to the output. Its last 5 characters must be typed back before the store is made.

## Which logins count

While there is a store, its proven file is the only list of logins that is used. A login whose values stay in Bitwarden or another place is an entry there with `refs`. Entries in `credentials.json` are shown as not confirmed and are refused until the user confirms them. This also holds when the store is switched off but its file is still there. If the file is missing or damaged, no login is used. That a folder has had a store is also noted outside it, in `~/.local/state/alterlab-hands/stores/`, before the store's file is written. So deleting the file does not bring the old list back, with the store switched on or off. All ways into Hands open the logins through `savedLogins()` in `src/logins.mjs`.

## Approvals

An approval is for one login as it was proven: its id, version, site, rules, fields and references. The store is proven before the question, after it, and again when the use is counted. A new value, rule or login of the same name needs a new question. So does a pause, also when it was lifted again. Any failure ends the approval.

Proving takes the key, and so a moment. Right before a value is typed, or a button or Enter sends it, the file is read and proven once more without any wait. For this Hands keeps the file key, which opens no value, for up to 30 seconds after a full proof. If the store was locked or changed in between, nothing is typed.

Questions of `hands mcp` go through the AI tool. Hands cannot see whether a person answered them. So it types a login from the store only if the user started it with `--trust-client yes`, or if a program that embeds Hands asks the person itself.

## Typing a login

- The field is looked at and written in a script world of Hands' own (`src/field.mjs`), not through Playwright's `fill`.
- Refused: a frame of another or an unknown origin, and a form or button that sends to another origin or another window. The form is compared again after the question and right before the value is written.
- From then on every request is checked before it is sent. One that carries the password or code to another origin is blocked. A script that sends it to another address of the same site needs a question that names the address.
- Buttons for a passkey, a security key, a fingerprint or a face are for the user, also during an approved sign-in. So are fields for a code that was sent to them. Only a code that Hands makes from a saved seed is typed.
- Refused while Playwright or Node writes a debug log (`DEBUG`, `PWDEBUG`, `NODE_DEBUG`).

## Keys

All keys are 32 bytes. `HKDF(k, p)` is HKDF-SHA256 with an empty salt and the info text `alterlab-hands-<p>-v1`.

| Key | Made from |
|---|---|
| device key | random; one per store, in the keychain under service `alterlab-hands`, account = `store_id` |
| wrapping key | `HKDF(device key, "device-wrap")`, or in `both` mode `HKDF(device key ‖ scrypt key, "device-and-passphrase-wrap")` |
| data key | random; in the file as `unlock.wrapped_key` |
| items key | `HKDF(data key, "store-items")` |
| file key | `HKDF(data key, "store-file")` |

In `passphrase` mode the device key is in the file as `unlock.wrapped_device_key`, sealed with `HKDF(scrypt key, "passphrase-wrap")`. The scrypt settings are N=2^17, r=8, p=1 and a random 16-byte salt. The passphrase is NFKC-normalised first. A reader refuses every other setting before it starts to work, and works on one passphrase at a time. A chosen passphrase needs 16 characters, 8 of them different, counted after the normalisation.

## Sealing

A sealed text is `base64url(nonce ‖ ciphertext ‖ tag)`: AES-256-GCM, 12 random bytes of nonce, 16 bytes of tag. This is the same as `seal` in Glove's vault. The authenticated data (AAD) is:

| Sealed thing | AAD |
|---|---|
| data key | `dek\|<store_id>` (as in Glove) |
| device key, passphrase mode | `device\|<store_id>` |
| a value | `alterlab-glove-item-v1\|<store_id>\|<login id>\|<field>\|<origin>\|<rules hash>` |

- `field` is `username`, `password` or `totp_seed`. `origin` is the exact scheme, host and port.
- The rules hash is the hex SHA-256 of the canonical JSON of `{ask_each_time, use_limit, valid_until}`, with `null` for a rule that is not set.
- No part may contain `|` or a control character.
- The plaintext of a value is `{"v":"<value>","p":"000…"}`, padded to a multiple of 128 bytes.
- An entry has either `sealed` (values here) or `refs` (`{field: {via, ref}}`, values elsewhere). `previous` holds the old `refs` after a move. `version` is a new UUID each time the values or references change.
- A sealed value is stored as `v1.` followed by the sealed text.
- `seals` counts seals under the data key. Before it passes 2^20, a new data key is made and every value is sealed again.

## The file

`~/.hands/logins.json`, mode 0600. `mac` is HMAC-SHA256 with the file key, over the canonical JSON of everything else. Canonical JSON has sorted keys, no spaces, whole numbers only, and is UTF-8.

It is written as `JSON.stringify(data, null, 1)`, and a reader takes these bytes only. A member that is there twice, a number in another form, or an unknown member is refused, also under a right MAC. Dates are `YYYY-MM-DDTHH:MM:SS.sssZ`. Base64url has one spelling. The file has at most 8 MB. Adding stops at 95% of that, so that counting and pausing still fit.

A reader must refuse the file if its form is wrong or the MAC does not match. It never repairs it. The same rules hold for `logins.json`, `logins.open` and `logins.paused`: an ordinary file with one name, owned by the user, readable by nobody else, not a link and not a pipe. The folder must belong to the user and must not be writable by others. Folders above it must belong to the user or root, and must not be writable by others unless they are like `/tmp` (sticky).

Names, sites, rules and counters are readable without the key. They are proven only when a value is opened or the file is changed. A value is opened with the site and rules that the user's approval was about, not with those now in the file.

Changes are made under a lock: read, prove, change, write a new file, flush, rename, flush the folder. The lock says which process holds it: its number, when it started, and on which start of which computer. It is taken over only if that process is certainly gone. If that cannot be told, for example from another container, Hands stops and names the file. If something fails after the rename, the new file is in place, and Hands says so. `logins.paused` holds names that were paused while the store was locked. They count as paused at once, and go into the proven file at the next unlock or change. Until then somebody who can write to the folder can delete them, and Hands says so.

Moving, moving back and refreshing are one write of this one file. They change only the values and references of the very login that was looked at. Its rules, pause and count stay as they are at that moment.

## The unlocked key

In `passphrase` and `both` mode, the wrapping key is kept for 8 hours: 8 bytes of end time (milliseconds, big-endian), 8 random bytes (`tag`), then the key XORed with 32 random bytes (`share`). `tag` and `share` are in `~/.hands/logins.open`. Both parts are needed. It goes into the kernel keyring, or else into `XDG_RUNTIME_DIR` if that is in memory and private. Otherwise unlocking fails. The masked key is never written to a disk by Hands.

Locking replaces `logins.open` first, so what is left in memory opens nothing, even if it cannot be cleared or belongs to another session. Then it clears the memory and looks again. `logins.open` lists, without saying where, each place a key was put since the computer started. A place that this process cannot see, such as another runtime folder, is reported as a remainder until it was looked at. Locking fails if the file could neither be replaced nor deleted.

## Known limits

- H5 is about values in this store only. A login whose values stay in Bitwarden or another place still trusts the answer that the AI tool passes on.
- A waiting pause can be deleted before the next unlock by somebody who can write to the folder. `pause` then has exit code 1.
- The note outside the folder keeps a deleted store from being ignored. Somebody who can write to the whole home folder can delete both.
- What is recognised as a passkey button or as a field for a sent code goes by its English name.
- After the last proof the browser still needs a moment to do the typing or the click.
- The check of requests finds the plain value and its usual forms (URL, form, JSON, HTML, Base64, hex). A script of the signed-in site itself can read the field and send it hashed, encrypted, in pieces, over WebRTC, or as a file-like body that Chrome does not show.
- Two answers of an AI tool look the same to Hands, whoever gave them. `--trust-client yes` is the user's word for it.
- Someone who kept a copy of `logins.open` and can read the kernel keyring can use a key that could not be cleared.
- A program running as the same user can usually read an unlocked keychain, or the memory of Hands.
- Replacing the whole file with an older copy is not noticed. An old use count or a removed login can come back.
- The 8 hours are enforced by Hands. If Hands does not run again, the kernel or the runtime folder keeps the key until it is cleared, at the latest at restart.
- Text in Node cannot be reliably erased from memory. Buffers are overwritten.
- If the key is lost, the logins are lost.
- macOS is not tested. There, the keychain sees the program as `node`.
