# alterlab-hands

Do a browser task once with your AI tool, rerun it in seconds without a model, in the accounts you are signed in to. Writes ask you first, and you get a receipt.

It runs on your computer with your own Chrome. Playwright does the browser plumbing.

**This is a first release (0.1).** Read [what is untested](#what-is-untested) before you use it on an account that matters.

**It never** creates accounts, solves CAPTCHAs, types card numbers, answers a bank's check or hides that it is automation. When it meets one of these, it stops and hands over to you. It signs in only with a login you saved for that site.

## What is untested

All tests run on made-up sites, with invented logins and test card numbers, on Linux.

- **Real sites.** Signing in, changing data and paying have never been tried on a real site. Only reading a few public pages has.
- **Stripe's own checkout.** Payments were tried on made-up pages, not on Stripe's page, not even in its test mode.
- **The keychain fallback.** Reading and saving logins in the macOS or Linux keychain has not been tried. Nor has 1Password. `pass` was tried only with a stand-in program.
- **Drawn signatures.** These do not work. Hands cannot draw on a page, so you sign yourself.
- **macOS and Windows.** Hands looks for Chrome there, but has never been run on either. Windows has no keychain fallback.

The Bitwarden login was tested with Bitwarden's real program, against a throwaway server with an invented account.

## Install

You need Node 22 or later, and Chrome.

```
npm install -g alterlab-hands
```

## Accounts

```
hands profile add shop --site https://shop.example --whoami https://shop.example/account --shows "me@example.com"
hands profile open shop      # sign in yourself, then close the window
hands mcp --profile shop     # your AI tool runs this
```

In your AI tool's MCP settings:

```json
{ "mcpServers": { "hands": { "command": "hands", "args": ["mcp", "--profile", "shop"] } } }
```

Your AI tool must be able to show you questions (MCP calls this "elicitation"). If it cannot, anything that needs your approval is refused.

Each account has its own Chrome profile and is only used on the sites you listed. With `--whoami`, Hands checks who is signed in before every task.

`hands batch jobs.json --parallel 3` runs saved tasks in several accounts at once. All questions arrive in one queue. Two accounts for the same site in one batch are refused.

## Saved logins

```
bw login                     # once, with Bitwarden's own program
hands login unlock           # Bitwarden asks for your master password, not Hands
hands login add shop --site https://shop.example --item "My shop"
```

Hands stores where a secret is kept, never the secret. Bitwarden is the default. The item in Bitwarden must list the site's address, or Hands refuses to use it. Items that ask for the master password again are left to you.

A local login store is being built, but it is not released and is switched off: see [docs/LOGIN-STORE.md](docs/LOGIN-STORE.md).

Without Bitwarden, use the system keychain (macOS, Linux): `--username keychain --password keychain --code keychain`. 1Password (`op=...`) and `pass` (`pass=...`) are supported too. These are [untested](#what-is-untested).

- Your AI tool sees only the name `shop`. The value goes from Bitwarden to the page.
- A login works on one exact address: not on subdomains, lookalikes, `http` pages or frames from another site.
- Passwords go only into password fields, and codes only into code fields.
- A form or request that would send the username, password or code to another site is blocked, and the sign-in stops. If the site's own script signs in through an address below that of the login (`api.shop.example` for `www.shop.example`, or another port), Hands asks and names it. Any other address is refused.
- A form that changes after the login was typed is not sent. Nothing is typed if a frame or background worker of the page cannot be watched. That includes a page whose own script has replaced the function that sends WebSocket messages after Hands put its hold there. The same check runs again before every step on a page that still holds the login, right before the button or Enter is pressed. If it fails, the step is not done, the sign-in ends and Hands tries to empty the fields that it filled in. Both have [limits](#known-gaps).
- Nothing is typed while Playwright writes a debug log, a trace or a HAR file.
- Hands asks once per sign-in, unless you add the login with `--ask never`. A refusal, a blocked request, a change or pause of the login, or going to another page ends that approval. The next page of the sign-in itself keeps it, but only if Chrome shows that this page is what submitting the login's form led to, and it was clear that this step was still to come. If the form is submitted and the page stays where it is, any page after that is a new question. If a page goes on by its own script without submitting a form, Hands asks again there. If the page cancels the form and signs in by script, as many sites do, the approval covers that one step. Hands asks again for the next field, and before the form is sent again. If a password or code field was already there, Hands asks again on the next page. On a page without a proper form it also asks before it presses the sign-in button. You can also set `--uses` and `--until`, or pause it.
- Known secrets are removed from page text, errors, questions, receipts and saved tasks. Hands takes no screenshots.
- Codes sent by SMS, and passkeys, are for you.

**Limits.** Hands cannot recognise a secret that a site shows in an unusual form, such as one letter per element. Nor can it stop the site's own scripts from sending your password on in a changed form. A username is looked for in requests to other sites only until you are signed in. Another program that uses the same Chrome can record what is typed. Hands notices when you change or replace a login in Hands, not when only its entry in your password manager changes. While Bitwarden is unlocked for Hands, another program running as you could use the same session and read your whole vault. To limit that, keep the logins for Hands in a separate Bitwarden account.

## Payment limits

```
hands card add visa --last4 4242 --currency USD --per-payment 50 --per-day 100 --shop https://shop.example
```

This is for a card the shop already has on file. Hands never holds a card number. A payment inside the limits runs without a question. Hands asks if it is over a limit, at another shop, repeated within 10 minutes, or if the page does not clearly show the amount and the card. Every payment is in the receipt.

Hands reads the amount from the page, so set a limit at your bank too. Without `hands card add`, every payment asks.

## Examples

The [repository](https://github.com/RapierCraftStudios/alterlab-hands) has 45 tasks on a made-up site: forms, settings, approvals, payments, mail, files and more. There, `npm run examples` plays each one with an owner who says yes and one who says no.

## Site manifest

A file that says what Hands may do on one site. You install it with `hands site add shop.json`.

```json
{
  "manifest": 1,
  "site": "https://shop.example",
  "reads": ["POST /api/search"],
  "never": ["close account", "DELETE /api/*"],
  "actions": {
    "set-price": {
      "title": "Change the price of an item",
      "risk": "write",
      "inputs": { "item": { "type": "string" }, "price": { "type": "number", "min": 1, "max": 500 } },
      "request": { "method": "PUT", "path": "/api/price/{{item}}", "body": { "price": "{{price}}" } },
      "check": { "goto": "/item/{{item}}", "find": "Price: {{price}}" }
    }
  }
}
```

- A declared write asks once, for the whole action, showing the values.
- It can send only the requests it declares. Then Hands reads the result back from the site.
- Any other write on that site is refused. Set `"other": "ask"` to be asked instead.
- A manifest can only tighten the rules. Nothing in it can switch off the question.
- An action can also be `steps` (clicks and typing) with a `sends` list.

## How "ask before any write" works

Hands asks before a button that announces a change, such as Delete or Pay. It judges every other button by what the page sends, so filtering, sorting and searching do not ask.

Button labels can lie, so Hands also holds what the page sends after each action: requests and WebSocket messages, including those of background workers, beacons, images, scripts and frames from other sites. If one could change something and you have not approved it, it waits for your answer.

Some sites change data on a plain link. Hands reads the address before opening it, and asks if it looks like an action, such as `/item/5/delete` or `?action=archive`. On a site where you are signed in, it also asks before a link that does not look like a page: `/orders/55` passes, `/go/55` asks. If that is wrong for a site, list the address under `reads` in its manifest, for example `GET /docs/*/send` or `WS /presence`.

**What this does not catch**
- A link that changes data but looks exactly like a page, such as `/items/5`. To be asked before every link, add the account with `--links ask`.
- A write hidden behind an address that ends in `search`, `filter` or a similar word. Hands lets these through, because many sites send searches as POST. Each one is in the receipt, marked "let through, not checked". `--links ask` or a manifest holds them.
- A script's own GET request that changes data, if its address gives no hint.
- A frame from another site that has nothing to fill in, such as an advert. What it sends is let through and listed in the receipt as "not checked", unless Hands clicked inside it.
- A page that sets out to get around these checks. They protect against mistakes, not against a hostile site.
- Requests to a different site than the page, unless they carry a sign-in header. Usage counters look the same, so they are let through.
- Writes more than 10 seconds after an action, which count as the page's own.
- Requests a new page sends while loading.

## Receipts

`hands receipt` shows what was done. Each entry is signed with a key made on your computer, so an edit, a missing entry or a cut end shows. `hands receipt share FILE` writes one run as a signed file, and `hands receipt check FILE` tells whether it is unchanged and which key signed it. It proves the file was not changed since. It does not prove what happened on the site, and it cannot stop someone who can use your key.

## Known gaps

**POST requests that only read**, with an address that does not say so, still ask once. List them under `reads` in a manifest.

**A rare 20-second stall.** Reading the page after an action sometimes gets no answer, mostly right after Hands closed a new tab that it could not watch. After 20 seconds the step stops with an error. The action itself may have worked, so treat its result as unknown until you have checked it on the site. Hands does not try again by itself.

**A request can hang after a refused tab.** On a site with a service worker, the first tab's next request can wait for a minute or longer after Hands has closed a new tab that it could not watch. In our traced test of exactly this case, 8 of 105 runs reached their two-minute limit with the version before the last changes to that watch, and 12 of 105 with the version after them. The cause is not known. As far as we know this only delays: in every run that finished, nothing had gone out that should not have. A run that reached its limit does not tell.

**A refused shared worker keeps blocking sign-ins until its tab is closed.** If a site's shared worker has replaced the function that sends WebSocket messages, Hands types no saved login anywhere in that Chrome while the worker runs. Chrome can keep it running after the page was left, because it keeps that page for the Back button. Closing the tab ends it, unless another tab uses the same worker.

**A short moment remains between the last check and the click.** Right before Hands presses the button or Enter with a saved login on the page, it checks that the page, its frames and its background workers are still watched. The press itself is a separate step just after that. If a script changes something in that moment, or in reaction to the press, Hands may not notice.

**Emptying the fields is best effort.** If that last check fails, Hands does not press, and tries to empty the fields it filled in. It has only a few seconds for that, and it tells you if the login may still be there. It cannot remove a copy that the page's own scripts have already made. For up to 10 seconds from the start of the step it blocks what the page tries to change on its site. After that, the page's scripts can send such a copy to the login's own site, and over a WebSocket that is no longer watched to any site. So change the password if you do not trust the page.

**Nothing else may control the same Chrome while saved logins are in use.** Another debugger or automation tool that is connected to it can start a new tab or worker before Hands watches it, and what is written below does not hold then. Hands cannot see or prevent that.

**A new tab connects to nothing until Hands watches it.** While a saved login is on a page, a new tab is offline for that moment, usually a fraction of a second. Its requests wait. A WebSocket opened in that moment fails, and the site has to open it again. A page that starts WebTransport, a WebRTC call, a shared worker or a new frame in such a tab stands still until Hands is ready. If Hands cannot watch the tab, it closes the tab. New workers wait in the same way. Whether or not a saved login is in use, a worker that Hands sees start but cannot guard is ended before it runs. Without a saved login, a worker that Hands does not see, for example in another tab, still starts. If Hands loses its own connection for this, it closes the tabs and ends the workers that were still waiting, ends the approval to sign in, and connects again with the next step. Until then, tabs and workers that were already running go on without that watch.

**"Preload pages" is off in Hands' Chrome profiles.** Otherwise a page could make Chrome connect to an address before Hands sees it. If you use the library with a Chrome you started yourself, switch that setting off there.

## Development

`npm test` runs the unit tests. `npm run test:browser` and `npm run examples` need Chrome and a display.

## Licence

Apache-2.0. See `LICENSE` and `NOTICE`.
