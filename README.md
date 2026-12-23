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

Without Bitwarden, use the system keychain (macOS, Linux): `--username keychain --password keychain --code keychain`. 1Password (`op=...`) and `pass` (`pass=...`) are supported too. These are [untested](#what-is-untested).

- Your AI tool sees only the name `shop`. The value goes from Bitwarden to the page.
- A login works on one exact address: not on subdomains, lookalikes, `http` pages or frames from another site.
- Passwords go only into password fields, and codes only into code fields.
- Hands asks once per sign-in, unless you add the login with `--ask never`. You can also set `--uses` and `--until`, or pause it.
- Known secrets are removed from page text, errors, questions, receipts and saved tasks. Hands takes no screenshots.
- Codes sent by SMS, and passkeys, are for you.

**Limits.** Hands cannot recognise a secret that a site shows in an unusual form, such as one letter per element. While Bitwarden is unlocked for Hands, another program running as you could use the same session and read your whole vault. To limit that, keep the logins for Hands in a separate Bitwarden account.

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

## Known gap

**POST requests that only read**, with an address that does not say so, still ask once. List them under `reads` in a manifest.

## Development

`npm test` runs the unit tests. `npm run test:browser` and `npm run examples` need Chrome and a display.

## Licence

Apache-2.0. See `LICENSE` and `NOTICE`.
