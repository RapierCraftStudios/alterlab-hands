# Changelog

## Not released

- A local login store for macOS and Linux, switched off until an outside review, and not in the package. See `docs/LOGIN-STORE.md`.
- Buttons for a passkey, a security key, a fingerprint or a face are for you, also during an approved sign-in. So are fields for a code that was sent to you.

## 0.1.0

First public release.

- Four MCP tools: `observe`, `act`, `save` and `run`. A saved task reruns without a model.
- A separate Chrome profile for each account, used only on the sites you list.
- Anything that changes data waits for your approval. The README lists what this does not catch.
- Saved logins from Bitwarden, with the system keychain as a fallback. Hands stores no secret.
- A saved password or code goes only to the site it was saved for: other forms and requests are refused, and so is a form that changes after typing. Nothing is typed while Playwright writes a debug log, a trace or a HAR file.
- Payment limits per card, per day and per shop. Anything outside them asks.
- Site manifests that say what Hands may do on a site.
- Signed receipts that you can share and check.

Not tested yet: real sites, Stripe's own checkout, the keychain fallback, 1Password, macOS and Windows. Drawn signatures do not work.
