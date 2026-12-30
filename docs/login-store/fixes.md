# Review of the local login store: findings and fixes

The store is **not released and switched off**. These findings come from two AI reviews on 24 December 2026: a first one of `5d9de35`, and a re-check of `037eddf`. Neither is an independent audit. The fixes below have not been re-checked by anybody else yet. Both commits are from the store's history before it was moved onto 0.1.0, and are not in this repository.

| Commit | What it has |
|---|---|
| `32e56fc` | 0.1.0. Its sign-in code already has the fixes for what the page can do (C1, C2, C5, H1) |
| `0ebfd4e` | The store with its earlier fixes, moved onto that code |
| `20029a2` | Tests for what was still open. 32 of the 43 tests in `store-recheck` and `review-store-browser` fail here |
| `f2887d9` | The fixes. All of them pass |

Tests are in `test/`. "Both ways" means that the suite also runs with its logins in the store (`HANDS_TEST_STORE=1`).

## Critical

| Finding | Fix | Tests |
|---|---|---|
| **C1** Known secrets could reach the model | 0.1.0: exact and flexible forms are both removed, everywhere text leaves Hands | `review-browser` and `acceptance`, C1, both ways |
| **C2** A login could be sent to another site | 0.1.0: checked form, sender and every request. An unwatched page gets nothing | `review-browser` and `acceptance`, C2, both ways |
| **C3** Unsigned old entries counted | One proven list. A note outside the folder keeps the old list out for good. `confirm` shows everything | `review-store`, `store-recheck` and `review-store-browser`, C3 |
| **C4** A made passphrase went to the output | Terminal only, and typed back before anything is made | `review-store`, C4 |
| **C5** Debug logs and traces held the value | 0.1.0: refused while anything records. Looked at again right before the typing | `review-browser` and `acceptance`, C5, both ways |

## High

| Finding | Fix | Tests |
|---|---|---|
| **H1** An approval went on to another login | Bound to the proven version. A pause ends it, also when lifted. The last look needs no wait | H1 in `review-browser`, `acceptance`, `store-recheck`, `review-store-browser` |
| **H2** "Locked" when it was not | A store with keychain only says so. Every place of a remainder is remembered. Unlock and lock wait for each other. Exit code 1 | H2 in `review-store`, `store-recheck` |
| **H3** Refresh and move undid other changes | One write, on the very login that was shown | `review-store`, H3 |
| **H4** A waiting pause could vanish | Reported as not final, exit code 1. **It can still be deleted before the next unlock** | `review-store`, H4 |
| **H5** The AI tool could answer for the user | Values of the store need `--trust-client yes`. **Logins that stay elsewhere still trust the tool** | `review-store-browser`, H5 |

## Medium and Low

| Finding | Fix | Tests |
|---|---|---|
| **M1** The last use was spent before typing | 0.1.0: counted right before the first field is typed | `acceptance`, H1.5 |
| **M2** Making a store could delete its only key | The key goes only if the file is not in place | `store-recheck`, M2 |
| **M3** A store could grow until it was unreadable | Size checked before writing, with room left for counting and pausing | `store-recheck`, M3 |
| **M4** A crash could block all writing | New lock, which tells a dead owner from one it cannot judge | `store-recheck`, M4 |
| **M5** Links, pipes and folders of others | One safe way to read for all files. The folder and those above it are checked | `store-recheck`, M5 |
| **M6** Settings could ask for 1 GB of memory | Only the settings that Hands writes. One at a time | `store-recheck`, M6 |
| **M7** Two readings of one file | One spelling, exact members and types | `store-recheck`, M7 |
| **M8** A test passed without running | It runs, and the test wrapper refuses a wrong call | `store`, the command line |
| **M9** The package had a native library | Neither the library nor the store is in it | `store-recheck`, M9 |
| **L1** Another text was judged than used | Normalised first | `store-recheck`, L1 |
| **L2** Keys left in memory, open helper | Overwritten also after errors. The helper gets a short list of settings and may answer 1 KB | `store-recheck`, L2 (helper). The overwriting has no test |
| **L3** Changed interfaces with the store off | Without a store, changes and errors come at once as before | `store-recheck`, L3 |

## Found while fixing

| Finding | Fix | Tests |
|---|---|---|
| Buttons such as "Use a passkey" could be clicked during an approved sign-in | They are for the user, always | `review-store-browser`, passkeys; `unit`, the words |
| A code from the model could be typed into a field for a sent code, if the page did not mark the field | Such fields are for the user, unless a saved seed makes the code. Both go by English words | `review-store-browser`, codes; `unit`, the words |
