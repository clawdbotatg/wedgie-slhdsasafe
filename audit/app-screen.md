# SLH-DSA Safe Signer: what the screen shows against what is signed

2026-12-10. Read: the working tree of `wedgie-slhdsasafe` (not committed yet; HEAD there is still PQ Safe Signer
`cd2add9`), the `.py` files only. The reader files are the same as wedgie-safe `de2611d` (checked with diff).
Run: the app's own `parse`, `read`, `risks`, `_new_owners`, `pages`, `confirm`, `ask`, `_page` on this Mac with
stub screen modules, the published clear-signing data `public/clear/49c92bde` (its roots are the app's roots),
the firmware's own `ui.wait` and `Keys` on a virtual clock, and two checks on MicroPython 1.29 (unix).
Nothing was run on a chain or on a wedgie. The scripts: `audit-slh/x/` (`h.py` is the harness, `txs.json` has
the three transactions below as hex).

Line numbers: `slhdsasafe.py` unless a file is named.

## Findings

| id | severity | what is wrong | where | how I know | the fix |
| --- | --- | --- | --- | --- | --- |
| S1 | **High** | **A "Daily limit" batch gives another key the whole Safe with 3 s and one small red line.** Three calls to the Safe's own Zodiac Roles: `enableModule(EVIL)`, `assignRoles(EVIL, the role)`, `scopeFunction(the role, Multicall3, aggregate3, any rule, options = 2 delegatecall)`. Pages: "Daily limit / this key may spend / 0xe1e1..." (white), "Daily limit / rule for / ETH sends / can't read it" (one small red line). Hold 3 s. EVIL can then run any code as the Safe. On a Safe with no Roles yet, three more calls set it up; they show as "Daily limit / set it up" and "Turn on / Daily limit", white (`scopeTarget` is folded away). `risks()` does not look at these calls. This is A2 of the 12-10 audit, still open. | `slhdsasafe_read.py:83-84` (white), `:103` ("can't read it" is a 2-part red line = level 1), `:248-259` (fold); `slhdsasafe.py:1042-1045` (level) | proved by running `x/t3.py` (F1a, F1b) and `x/dump.py` (H1: to MultiSend 1.4.1 `0x38869b…b526`, value 0, operation 1, data in `x/txs.json`, 996 bytes: 2 pages, hold 3000). The Roles contract's side (that options 2 lets the role delegatecall) is from its source, not run. | In `risks()`: any call, alone or in a batch, to `roles_of(safe)`, to the module factory, or `enableModule` on the Safe: level 2, "Gives another key power over this Safe". This app has no daily limit: it can make every "Daily limit" page red. In the reader: a rule it can't read, a delegatecall option, `assignRoles` to a key it has no name for: red, 3 parts. |
| S2 | **High** | **A recovery guardian that is not the user's takes the Safe after 7 days. No red at all.** Batch: the Safe `enableModule(0x088f…33f2)` (the 7-day Candide recovery module, a name the book knows, so not red), then that module `addGuardianWithThreshold(EVIL, 1)`. Pages: "Turn on / A module: can move any money / 7-day recovery", "Add recovery guardian / Guardian 0xe1e1… / Guardians needed 1 / Wait before takeover 7 days". All white, one press each. If the module is already on, it is one call. | `slhdsasafe_book.py:8-10, 63` (a named module is never red); `slhdsasafe_7730.py:597-598` (RISKY has no guardian call); `slhdsasafe.py:971-990` (only addOwner and swapOwner) | proved by running `x/t6.py` and `x/dump.py` (H2: to `0x38869b…b526`, value 0, operation 1, data `0x8d80ff0a…` 356 bytes in `x/txs.json`: 3 pages, hold 0, nothing red). The descriptor is in root a (no "not audited" line). The module's side is not run. | In `risks()`: `enableModule`, `setGuard`, `setFallbackHandler`, `setModuleGuard` on the Safe are level 2 whatever the address is called. A call to a module in `RECOVERY` that adds a guardian or lowers the count: level 2, the address in full. |
| S3 | Medium | **A new spending key with a huge daily limit reads white.** Roles calls `enableModule(EVIL)`, `assignRoles(EVIL)`, `setAllowance(USDC, 1e15, 1e15, 1e15, 86400)`: "Daily limit / this key may spend / 0xe1e1…" and "Daily limit / 1000000000 USDC / a day with just Face ID". One press each. The words are true but nothing is red, and "Face ID" is not what this key is. An approval to an unknown spender is red; this is the same thing. | `slhdsasafe_read.py:83-84, 113-117` | proved by running `x/t3.py` (F2, F2b), `x/dump.py` (M1) | With S1: a key the wedgie has no name for is red on `assignRoles`. |
| S4 | Medium | **removeOwner, changeThreshold and disableModule are white, one press.** "Remove owner / THIS wedgie / Then must sign 1" has no red. In a Safe with a second owner, removing this wedgie's owner or lowering the count to 1 gives that owner the Safe alone. The second owner has to sign too, or the count is already 1. The 12-10 fix left these out on purpose. | `slhdsasafe.py:971-990`, `:993-1002` | proved by running `x/t1.py`. Example: to = the Safe, value 0, operation 0, data `0xf8dc5dd9` + prev + this wedgie's owner + `…01` | `risks()`: removing this wedgie's own owner: level 2 "This wedgie will no longer own this Safe". A lower count: level 1 at least. |
| S5 | Medium | **Some lines that mean "can take all" or "can't tell" get 3 s, not 6.** The level is 2 only for a red line with 3 parts. These are 2-part red lines: "a hash it can't read" (`approveHash`, on any address), "DELEGATECALL: can do anything" inside a call a descriptor reads, "N bytes it didn't read", "N (unknown token)", an enum value with no name, Roles "can't read it" and "every Ns". A5 of the 12-10 audit, still open. | `slhdsasafe.py:1042-1045`; `slhdsasafe_7730.py:492, 526, 570, 653-654`; `slhdsasafe_8362.py:16` | proved by running `x/t2.py` (approveHash: hold 3000); the others read only | In `confirm`: these texts are level 2. Or the reader marks them (a third part). |
| S6 | Medium | **Only nine selectors make an address red.** `RISKY` is a list (approve, increaseAllowance, enableModule, setGuard, setFallbackHandler, setModuleGuard, setApprovalForAll, Permit2 approve, permit). The trusted data has other calls that give someone rights, and their address is plain: Aave "Approve Manager" showed `Position manager 0xe1e1…` white, 3 s only for "not audited". Also in the data: "Create session", "Set … operator", "Approve borrowing", "Grant … role", "Transfer ownership". And a name beats red: `enableModule(the Instant relay)` and `setFallbackHandler(the Instant relay)` are white, one press. | `slhdsasafe_7730.py:597-598, 617, 637-639`; `slhdsasafe_book.py:63` | proved by running `x/t11.py`, `x/t6.py`, `x/t10.py` (the list of such descriptors) | Names never clear red on the four Safe calls (with S2). For the rest: the descriptor says which field is a grant, or this stays a known gap, written down. |
| S7 | Medium | **The wedgie can't tell whose Safe it is.** The Safe's address is on every page in full, but the wedgie never works out the Safe that goes with its owner, and the home screen shows the owner only. A page that shows a deposit address of a Safe it made itself is not caught. A4 of the 12-10 audit, still open. | `_card` 852-862, `draw_home` 496-522 | read only | Work out the Safe address on the wedgie, show it, mark a Safe that is not this wedgie's. |
| S8 | Low | **Five inputs are refused, not warned** (the rule is: never refuse). (1) A big line over 28 characters: `approve(EVIL, 2^200)` on USDC: "too much to show". (2) An unknown call that carries about 1e15 ETH or more. (3) A nonce over about 12 digits. (4) Roles `assignRoles` whose last word is the list length: IndexError out of the reader. (5) On MicroPython, a `multiSend` length word of 2^31 or more (2^63 on unix): OverflowError in `_new_owners`. None of them signs. | `slhdsasafe_7730.py:661-669` (only 2-part lines are wrapped); `slhdsasafe_read.py:173, 82`; `foot` 1052-1058; `_new_owners` 981-982 | proved by running `x/t7.py`, `x/t9.py`, `x/mp2.py` (MicroPython) | Wrap or shrink big lines too. `_rows` for the "+ value" line. In `_new_owners`: `if n > len(data): return out`. Catch any Exception from the reader as the plain red page. |
| S9 | Low | **The hold is on the last page only.** A red page first, then pages of one press, then the hold. A7, still open. | 1063, 1067 | proved by running (every run above) | Hold on each red page. |
| S10 | Low | **A descriptor is taken for a token.** `token()` reads parts 3 and 4 of any proven structure under that chain and address. A descriptor put in the token list gives ticker = its selector, decimals = its intent. Most uses then fail red; a ticker field would show `b'\t^\xa7\xb3'` instead of the red "a token it doesn't know". A14, still open. | `slhdsasafe_7730.py:160-165` | proved by running `x/t9.py`: `token()` returned `(b'\t^\xa7\xb3', 'Authorize spending')` | In `token()`: the structure has 6 parts, the ticker is a str, the decimals an int. |
| S11 | Low | **MultiSend 1.5.0 with `to` = 0** (the Safe itself): the page is "Unknown / can't read this / on 0x0000…0000". Red, 6 s, and add/swap owner get the red owner page too. But the words name the wrong address, and the Safe descriptor is not used. A9. | `slhdsasafe_read.py:212-214`; `slhdsasafe_7730.py:530-535` | proved by running `x/t2.py`. Whether 1.5.0 really reads 0 as the Safe: not checked | In `batch()` for the 1.5.0 addresses: `to` 0 becomes the Safe. |
| S12 | Low | **Pages can be folded away.** `scopeTarget` (which contract the role may call) went into "set it up" and had no page of its own (seen in S1). An exact approval to a named router is dropped when the next page is that router's swap and any line of it equals the amount. | `slhdsasafe_read.py:238-259` | proved by running (S1); the swap fold read only | With S1. The swap fold: match the "pay" line only. |
| S13 | Low | **Amounts are cut to 6 decimals** in a batch's sends, in "+ value" lines and in token amounts (cut, not rounded up; under 0.000001). A plain send shows every digit. A Roles target that is not a known token shows as `0x1234..abcd` (short). | `amount` 122-132; `slhdsasafe_read.py:65, 92, 173` | read, and seen in runs | Every digit, as `eth()` does. The address in full. |
| S14 | Low | ETH sent with a call may not be said when the descriptor reads the value field for something it does not draw. A8, still open. | `slhdsasafe_7730.py:280-281` | read only; no descriptor of that shape was looked for | Mark it shown only when a line was drawn. |
| S15 | Low | "THIS wedgie" and the owner check trust the saved address (`/saves/slhdsasafe/owner`) when its key matches. Whoever can write that file (not the USB host, unless let in) makes its own address read "THIS wedgie" and skips the red page. | `find_owner` 473-480; `risks` 998 | read only | Work the address out again before an owner change is shown as "THIS wedgie". |
| S16 | Info | `find_curve` sets `signer = None` as a local name (line 411 has `global curve, owner` only). `signer` keeps the old address until the home screen is drawn. Nothing signs in between today. | 411, 426 | read only | `global curve, owner, signer`. |
| S17 | Info | The home screen with no address shows `key[:32]`: PK.seed only, not the root. | 508-509 | read only | Show both halves or a hash. |
| S18 | Info | Whole 32-byte words after the arguments are not seen ("+N bytes at the end" is for a part word only). An intent is cut at 30 characters. A "robot-checked" descriptor (root c) has no red line. On a chain the app has no name for, the eight MultiSend addresses are still read as MultiSend, with 3 s. | `slhdsasafe_wire.py:286-291`; `slhdsasafe_7730.py:672-676` | read only | Known limits: write them down. |

## The A1 fix, call by call

Wedgie with both keys, `both: true`, the Safe descriptor sent along (the least red a host can get). "No bundle"
is always the red "Unknown / can't read this", 6 s.

| call | red page, 6 s? |
| --- | --- |
| addOwnerWithThreshold(not this wedgie), alone | yes (the owner page) |
| swapOwner(…, new = not this wedgie), alone | yes |
| the same as call N of a MultiSend 1.4.1 / CallOnly batch | yes |
| the same in a 1.5.0 batch with `to` = 0 | yes |
| nested MultiSend, 2 and 3 deep | yes ("Danger", the reader's; the owner page too at 2 deep) |
| multiSend with offset 64, an empty batch, a batch to an address that is not MultiSend | yes ("Danger") |
| delegatecall to anything else | yes |
| a CALL (operation 0) to MultiSend with an owner change inside | yes (does nothing on chain) |
| trailing bytes, short data, dirty high bytes in the address | yes |
| addOwner / swapOwner to this wedgie's own owner (the owner is checksummed, the compare is lower case: fine) | no red, right |
| enableModule, setGuard, setFallbackHandler (address with no name) | yes |
| the same with a named address (recovery module, relay, router, lender, the Safe's Roles) | **no** (S2, S6) |
| setModuleGuard, setup, execTransaction on the Safe itself | yes (no descriptor: Unknown) |
| removeOwner, changeThreshold, disableModule | **no** (S4) |
| Zodiac Roles calls on the Safe's own Roles | **no**: white or 3 s (S1, S3) |
| recovery module: add guardian | **no** (S2) |
| approveHash | 3 s only (S5) |
| approve / permit / setApprovalForAll to an address with no name, or unlimited | yes |
| other calls that grant rights (Aave position manager, sessions, operators) | **no** (S6) |
| gas refund (gasPrice not 0) | yes |

## What held up

- Every field of the Safe transaction hash is the one shown: one dict is parsed, hashed and read. The Safe
  address (checksummed, with blockie), `to`, the chain name or number, the nonce are on screen in full. A plain
  send shows every digit. `gasPrice` not 0 is a red page; `safeTxGas` not 0 is a warning; `baseGas`, `gasToken`,
  `refundReceiver` do nothing when `gasPrice` is 0.
- Address compares are all lower case against lower case (`_adr`, `hx`, `owner.lower()`, `signer.lower()`).
  Proved for the checksummed owner.
- `_new_owners` and the reader's `batch()` take a batch apart the same way; where they could differ (offset,
  bad lengths) the reader shows "Danger".
- Presses: a press held from the page before never answers, a press in the first 600 ms is dropped and must be
  made again, a hold counts from a new press after 600 ms, red during a hold says no. Proved with the
  firmware's own `wait` and `Keys` (`x/t8.py`). Only real pins count (`physical=True`). The app reads no USB
  while a question is up, so a host can't swap the page under a finger.
- "Too much to show" is an error and never a signature. Every risk page fits (all five risks at once, a
  78-digit chain id): proved (`x/t7.py`).
- The memory ladder: each try builds all pages again; the level (0, 3 s, 6 s) comes from those pages. A later try is
  never less red (no bundle: "Unknown", red; plain: red). The last failure signs nothing.
- Descriptors: a structure counts only if its own bytes hash up to a built-in root (leaf and node hashes are
  told apart; chain, address and selector are inside the hashed bytes). The lookup is by chain, `to` and
  selector. A token can't stand in as a descriptor. A descriptor that breaks the reader ends on the red page.
- Data in pieces ("@") is hashed and shown from the same bytes. A stale bundle is still proven or ignored.
- The home screen shows nothing the host chose: the owner address, fixed notes.

## Not checked

- The `.mpy` files against their `.py` (the wedgie runs the `.mpy`).
- On a chain or a fork: S1, S2, S3 end states (Roles 2.1.1, Candide's module), MultiSend 1.5.0 and `to` = 0.
- What the roots hold: that `release.py` built them from the registry commit it names, every descriptor's
  words against its contract, the token list. `slhdsasafe_8362.py` (switch, custom encodings) was read once,
  not tested. The review round's signature check (`p256`, `chip_verify`).
- The firmware beyond `ui.wait`, `Keys`, `buttons`, `title`: the slot, `wedgie.lines`, `loader`, the screen
  driver, button bounce on a real board, draw times.
- Real memory: no MemoryError was forced; the ladder was read, not run.
- The web page, the keys and the signature bytes (the other review). That the P-256 half also signs for a
  Safe Signer Safe (A3) is theirs.
