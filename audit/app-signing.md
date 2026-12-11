# SLH-DSA Safe Signer: the keys and what gets signed

Read on 2026-12-10: `wedgie-slhdsasafe` working tree (`slhdsasafe.py`, `_addr`, `_key`, `_keccak`, README), the
signer `scratchpad/pq/mp/slh/slh.c`, `wedgie-pq/contracts/src` (`BothSigner`, `SlhSigner`, `BothSafeFactory`,
`SlhSafeFactory`), the firmware helpers. Line numbers are `slhdsasafe.py` unless a file is named.
Nothing was run on a wedgie. The experiments ran on this Mac; the scripts are in
`scratchpad/audit-slh/work/` (`t1.py` to `t4.py`, `solverify.py`).

No way was found for a USB message to get either key to sign something that was not shown and confirmed
with a real press. The open problems are around it: what the app trusts from its saved files, what the chip
key's half is worth on its own, and clean-up on error paths.

## Findings

| id | severity | what is wrong | where | how I know | the fix |
| --- | --- | --- | --- | --- | --- |
| F1 | Medium | **The saved files are believed without asking the chip.** `owner.json`'s address is used as "this wedgie" on the home screen, as the "THIS wedgie" name in the reader, as the address a new owner is compared with, and inside `slhHash`. It is matched on `v`, `pk`, `x`, `y` and its length only; the address itself is never worked out again. `pk.json` and `curve.json` are shown and sent (`hello`, `pq_key`) with no check against the chip at start. `locked.json` is the word shown for "locked". Another app that rewrites `owner.json` to its own address gets: `addOwnerWithThreshold` / `swapOwner` to that address reads "THIS wedgie", no red page, one press. On a one-key Safe (a wedgie with no chip key, or a version 12 Safe) that signature is good on chain and the Safe is gone: A1 again, through the file. On a both-keys Safe the same change only breaks signing (the SLH half then binds the wrong address). A rewritten `curve.json` makes the wedgie show, and sign under, an owner contract whose P-256 half is someone else's key: a new Safe made from that address "needs both keys" on the screen but the chip key is not one of them. A rewritten `pk.json` shows another key's address as this wedgie's; signing then stops ("not this key"). | `find_key` 445-452; `find_owner` 473-480; `risks` 998-1002; `slhdsasafe_book.py` 59-61; `on_sign` 1137; `draw_home` 501-518; comment at 409-410 leaves the check to wedgie.dev | Read the code. `slhHash` on the device is `keccak(DOMAIN, chain, owner, h)` with `owner` from RAM, loaded from the file. `t2.py`: a signature made over another owner address does not pass `SlhSigner` for the real one. Precondition: code on the wedgie that writes files (the stated threat). Such code can very likely do worse (nothing I read checks an app's files when it starts, `slot.open_app` 82-90), which is why this is not High | Never use the saved address unchecked. Work the owner address out at every start (a few seconds), or at least before the first signing and before the reader runs. Before a `both` signing, read the chip key's public half from the chip (DATA[11], checked by `_signs`) in the same chip session and compare with `curve`. Check `pk` against the chip once per start (`same_key()`: one small tree). Take "locked" from `is_locked()`, not the file |
| F2 | Medium | **The chip key's half is a whole approval somewhere else (A3 / contract C1, still open).** With `both: true` the P-256 key signs the bare Safe tx hash as a WebAuthn message. `BothSigner.verify` gives the curve signer `hash` itself. Safe's passkey signer for the same key is also a valid sole owner of a Safe (Safe Signer's Safes use this very key, KEY2). So this app, with warn-only rules, can sign for a Safe Signer Safe. The page picks `both`; the last page never says which keys sign, except the "SLH-DSA key alone" warning. | `on_sign` 1077, 1126-1137; `parse` 768; `risks` 1003-1005; `BothSigner.sol` 43 | `t1.py`: the digest is byte for byte Safe's WebAuthn message (authenticator data 37 bytes, flags 05, the JSON, `origin` field). `BothSigner.sol:43` passes `hash`, not `slhHash(hash)`, to `curve`. The person still sees the real Safe and the real transaction and presses, so nothing unconfirmed is signed | In the contract: the curve key signs a hash tied to the chain and the BothSigner too (a new BothSigner; the app then signs that). Until then: say on the last page which keys sign and for which owner |
| F3 | Low | **"No byte of an unchecked signature ever leaves" has a hole.** The signature is written to `/saves/slhdsasafe/sig.bin` before it is checked. A locked wedgie gives any `/saves/` file to the host with no press (`slot.py` 259-265, 320-330). The file is emptied in `finally`, but not at start. A host that cuts USB power between the flush (343) and the end of the check, then asks `get /saves/slhdsasafe/sig.bin` after the restart, has a whole signature that the last check never passed. Emptying a file also leaves its bytes in the flash's free blocks. | `_sign_checked` 343-360; `_open_sig` 289-297; `_empty_sig` 300-306; `run` 1419-1438 (no empty at start) | Read the code and `slot.py`. What is in the file has passed each step's own check in `slh.c`; `t4.py` ran 3,000 single faults (hash outputs and state bits) and none got past a step, so this needs a fault the steps miss plus a timed power cut | Keep the file outside `/saves` (the root is not readable while locked). Empty and delete it at every start, before `hello`. Say "kept on the wedgie until checked", not "nothing stays" |
| F4 | Low | **`on_sign`'s clean-up closes the file before it wipes (A11 was fixed in `make_key` only).** If `f.close()` raises (a full or failing flash: the same error that broke `f.write`), the wipes of `part`, `vst`, the secret `p`, the signer state and free memory are all skipped. The state lives in `room`, a block kept for good, so SK.seed stays in RAM until the next signing. Nothing checks free flash before 17 KB is written. | 1187-1201 (compare 389-400); `_open_sig` 289-297 | Read the code. `slh_t` holds `sk_seed` twice (`slh.c` 156-158) until the last layer or a wipe | Wipe first, in its own `try`; then close and empty the file, each in its own `try`. Check free flash before asking for the press |
| F5 | Low | **`pq_make` still uses and can lock the chip key with no press (A12, second half).** With a key saved and no `curve`, `on_make` calls `find_curve()`: the chip signs a random digest with KEY2, and if a Safe Signer key was made but not locked, KEY2 and DATA[11] are locked for good. No question first. The signature does not reach the host. | `on_make` 1239-1241; `find_curve` 415-416; `slhdsasafe_key.py` 32-36, 71-78 | Read the code. The digest is `sha256(chip random)`, never the host's | Ask before `find_curve()` whenever it may lock ("Lock the chip key? For good"), or only read metadata until a press |
| F6 | Low | **"locked: true" can be said for a key the chip does not hold.** `on_lock` answers locked when the chip's slot is sealed, without `same_key()`. The start-up `locked` is the file's word. The comment at 1280 promises the opposite. | `on_lock` 1275, 1289-1290; `find_key` 451 | Read the code. Case: a key saved before version 6, the seed rewritten and then locked by another app; signing fails later with "not this key" | `same_key()` before any "locked: true". At start use `is_locked()` when the driver is loaded anyway, or show "locked" only after a check |
| F7 | Low | **A save that is not the shape expected stops the app (A13, second half).** `curve.json` as a list or string: `curve["x"]` raises in `find_owner`, called outside any `try` in `run`. `pk.json` as a number or dict: `draw_home` raises in the main loop. `review.json` not a dict: `review_round` raises while building `hello`. The app can't start until the file is removed. | 474-475 with 1435; 508-509; 672-673 with 1436-1438 | Read the code | Check type and shape in `find_key` (pk: 64 hex; curve: dict with two "0x" + 64 hex) and treat anything else as no save |
| F8 | Low | **A failed last check in `on_make` leaves the key saved.** If `same_key()` fails after the lock, the host is told "don't use this key", but `pk` is saved, `key` is set and `locked` is true. The wedgie shows the address as its own from then on. | 1230-1237 | Read the code | Save `pk` only after `same_key()`; on failure delete it and clear `key` |
| F9 | Low | **The "secret already in the chip" warning can be switched off by a file, and the seed is not as untouched as the README says.** `mine.json` true turns the warning "It may be known. Press no." into "this wedgie's own secret". A make cut off between `make_seed` and `lock_seed` leaves `mine` true and the slot open to rewriting. The seed is chip random that passes through the RP2040 and the I2C wires once (177); it is readable in the slot for the moment between the write and the metadata; nothing wipes it if `lock_seed` raises (1221-1224 have no `finally`). The README says "The seed never leaves the chip". The question shown when the secret was already there does not say it will be locked for good (1217, 1224). | `on_make` 1214-1224; `make_seed` 175-178; README "What it does" | Read the code | Set the metadata (read: never) before the write if the chip allows, else erase on failure. Wrap 1221-1225 in `try/finally: done(None, None)`. Don't trust `mine` once the slot is sealed by this app's own rule: keep it, but always say when the secret was not made in this run. Fix the README line |
| F10 | Low | **The signer in the app was built before the source I read was last changed, and that source is in no repo.** `slhdsasafe_slh.mpy` is byte for byte `scratchpad/pq/mp/slh/slh.mpy` (built 13:05). `slh.c` there was saved at 13:15. `wedgie-pq` master's `mp/slh/slh.c` has no root check in `begin`, no test context. The README sends readers to wedgie-pq for the source. | sha1 `6360bcaf...` for both `.mpy`; `ls -l` times; `diff` of the two `slh.c` | Ran it. The built object (`build-armv6m/slh.o`) does have `wrapped`, `py_check`, `py_check_hash` and `slh_root`, and the `.mpy` has the "not this key" text, so the features are in; an exact match with the source was not shown | Commit `slh.c`, rebuild from the commit, put the commit in the README, compare the `.mpy` hash in a test |
| F11 | Info | `find_curve` sets `signer = None` without `global signer` (411, 426): the name stays the old owner until `find_owner` runs. Harmless today (`find_owner` resets it at 467 before any request is read), one edit away from a wrong "THIS wedgie". | 411, 426, 467 | Read the code | Add `signer` to the `global` line |
| F12 | Info | `pq_data` takes empty pieces without end and 8,000 one-byte pieces; the list fills the heap. It only stops the app: the low-memory pages are redder, never quieter. | `on_data` 617-635 | Read the code | Refuse an empty piece; cap the number of pieces |
| F13 | Info | The native module still exports `begin` (any parameter set, any message, no prefix). The app never calls it. Line 227 forbids a 128s key from these bytes, but only by word. | `slh.c` 953-962, 1074 | Read the code | Leave `begin` out of the wedgie build |
| F14 | Info | **The chip guards the seed, not the key.** The slot's use rule is "always" (178, 189). Any code on the RP2040 that reaches the chip can derive the 64 bytes with the two labels, and can have KEY2 sign any digest. `chipask.py` says of itself "Not a wall". A wedgie that was opened to a computer (a yes to "let this computer in") gives that computer both. The derived bytes cross I2C in the clear at every signing. | `parts` 224-232; `optiga.py` 333-344; `chipask.py` 8 | Read the code | Know it. Say it in the README: both keys are as safe as the code that runs on the wedgie |

## A1 to A14 from the sibling's audit, as they stand here

The reader files (`_read`, `_7730`, `_8362`, `_book`, `_wire`, `_roots`) are the same bytes as the audited
version 14's copies with the name changed (diff: 0 lines). So anything that needed a reader change is open.

| # | status here | evidence |
| --- | --- | --- |
| A1 | **fixed**, with F1's limit | `signer` is set where `owner` is (467, 479, 487). A new owner that is not `owner` is a red group, hold 6 s, alone or in a MultiSend, two levels deep (971-1002). `removeOwner`, `changeThreshold` are not red, as in the sibling's version 16. "This wedgie" is whatever `owner.json` says (F1). `signer` slip in `find_curve` (F11) |
| A2 | open | `slhdsasafe_read.py` 81-103 unchanged: an unreadable rule is still a small red line |
| A3 | partly | one-key signing when a chip key exists: a warning, 3 s (1003-1005). The last page never says "both keys". The chip key still signs the bare hash; the contract is unchanged (F2) |
| A4 | open | `slhdsasafe_addr.py` has `address` and `both` only: no Safe address is worked out, no Safe is marked as this wedgie's |
| A5 | open | the rule is the same (1042-1045: 2 only for a red line with a kind); reader unchanged |
| A6 | **fixed** | 1006-1008: "safeTxGas is not 0", 3 s |
| A7 | open | the hold is only on the last page (1063, 1067: `ms if i == n - 1 else 0`) |
| A8 | open | `slhdsasafe_7730.py` unchanged (`value_shown` 281, 514-519, 567) |
| A9 | partly | the owner check reads `to` = 0 inside a batch as the Safe (975). The reader's page text is unchanged |
| A10 | **fixed** | a chain of blocks, no list (251-258). Holds if MicroPython zeroes new blocks (its default); not checked on the build |
| A11 | partly | `make_key`'s `finally` wipes first (389-400). `on_sign`'s does not (F4). `make_seed` to `lock_seed` has no wipe on error, README not changed (F9) |
| A12 | partly | `pq_lock` reads the lock state first and derives only after the hold (1274-1283). `pq_make` still signs with, and can lock, the chip key with no press (F5) |
| A13 | partly | matched on `v`, `pk`, `x`, `y`, and a 42-char string (477-478). Other saves that aren't the right shape still stop the app (F7). The address is still believed (F1) |
| A14 | partly | presses are cleared before the draw (`_page` 881, `ask` 531) and after it, with 600 ms of settle, by `ui.wait` (`ui.py` 250, 276). Merkle leaf types: `_7730` unchanged, open |

## What held up

- **Every path to a signature goes through a real press.** `S.begin_hash` is called only in `_sign_checked`
  (330, 332), which is called only by `make_key` (384, the test message) and `on_sign` (1160, after `confirm`
  returned True). `c.sign(KEY2, ..)` is called only at 432 (after `confirm`) and in `slhdsasafe_key._signs`
  (a chip-random digest, result never sent). `confirm` always has at least one page (`read` 963, `_fit` 874)
  and returns True only when every page got a green from `Keys(physical=True)` (1038, 530; `lcd.py` 373-406:
  USB presses never reach such keys). The firmware's own `chip` request signs with the factory key, not KEY2.
- **Each hash is built on the device from the fields shown** (`t1.py`, `t2.py`):
  the app's keccak equals pycryptodome's on 300+ lengths; the two EIP-712 type hashes and `BOTH_DOMAIN` are
  the keccaks of the right strings; `safe_tx_hash` equals my own for a full set of fields; the WebAuthn digest
  equals Safe's message; `slhHash` equals `keccak(abi.encode(DOMAIN, chainid, address(this), hash))`.
- **The signer's bytes are what `SlhSigner` takes.** I wrote `SlhSigner.verify`'s assembly out line by line
  in Python (`solverify.py`). A signature from `slh.c` over `00 00 || hash` passes; one flipped bit fails; a
  `both` signature fails for the bare Safe hash and a one-key signature fails as the `both` half; the new
  key's test signature (`00 04 "test" || zeros`, 38 bytes) fails for any 32-byte hash of that form. Same
  message twice: same bytes.
- **The addresses are the chain's** (`t3.py`, Base, Alchemy): `SIGNER_CODE` and `BOTH_CODE` equal the build's
  creation code (keccak `b13bab45..52c2`, `d1873421..9945`); the curve signer equals Safe's factory
  `getSigner`; `address(pk)` equals `SlhSafeFactory.ownerOf`; `both(pk, x, y)` equals
  `BothSafeFactory.ownerOf` (`0xAFC1...729b`).
- **The owner address in `slhHash` is never the host's.** It is `owner` from RAM (1137); no request sets it.
  (The file can: F1.)
- **A wrong saved `pk` signs nothing.** PK.seed is compared (1158) and `slh_begin` works the root out again
  and refuses (`slh.c` 469-474).
- **`both` buys the host nothing unconfirmed.** `both: false` gives a signature over the bare hash: good only
  where the SlhSigner alone is the owner (a version 12 Safe), useless on a both-keys Safe, and warned about.
  `both: true` on a one-key Safe gives two signatures that Safe does not take. Neither half can stand in for
  the other (`t2.py`). An SLH signature is only ever over a Safe transaction hash or its `slhHash`.
- **Single faults in the signer** (`t4.py`, 3,000 random trials, bit flips in hash outputs and in the state,
  216,388 hashes per signature): 2,205 stopped at a step with every earlier part equal to the clean run's,
  795 gave the clean signature. None gave other bytes. None reached the last whole check.
- **The memory ladder can't sign a page that was not shown.** Each retry runs the whole of `confirm` again
  (1094-1111); `ok` is one complete pass. The fall-back page is red (`_bare` 903-909), and `risks` still
  reads the whole transaction. "Too much to show" is an error, not a signature (1112-1114). The hash is made
  again on each try from the same `tx`; no reader writes `to`, `data`, `value` or any signed field.
- **Fields.** `_num` takes ints and digit strings below 2^256, no bool, no float (721-727). `_adr` is 42
  chars of hex (730-733). `operation` above 1 is refused (764). A nonce too long for the foot is an error
  (1052-1058). `tx` that is not an object fails before anything.
- **Requests can't interleave.** One thread: nothing is read from USB while a question is up or a signature
  is made. A second `pq_sign` waits and needs its own presses; the first 600 ms drop presses.
  `pq_data` / `pq_clear` are used up by the next `pq_sign` whatever happens (742-747).
- **The secret in Python** is one bytearray (`parts`), passed as views (270-273, 326-332), zeroed by `done`
  on the paths I traced (public_key 275-277, make_key 389-395, on_sign 1161 and 1199) except F4. The chip
  driver is dropped before the last fill (1198). The state is wiped by `slh.c` on every fault and after the
  last layer, and again by `S.wipe`.
- **The lock.** `_sealed` wants lifecycle 07, a change rule closed at 07, read never, derive always, no
  update rule (184-189). `lock_seed` sets and reads back each rule before the lifecycle (214-221) and runs
  before the key is worked out (1224).
- **Making the key.** Two derives must agree, two roots must agree, a test signature must check, then a
  third derive after the save (374-388, 1234). A real press starts it on the wedgie (1440) and a second real
  press answers the question.

## Not checked

- Anything on a real wedgie or a real Trust M: the lock's effect, default rules of DATA[11]
  (`slhdsasafe_key._locked` looks at the lifecycle only; this app's own `_sealed` says that alone protects
  nothing; the file says it was tried on a chip on 10-15).
- The `.mpy` files against their sources (see F10). `slhdsasafe.mpy` against `slhdsasafe.py`.
- The screens: what the reader, the descriptors and the roots show. Another reviewer.
- `ui.wait`, `loader`, `slot`, `save` beyond the lines quoted; whether the firmware checks an app's files at
  start (I saw no such check).
- That MicroPython on this build zeroes new blocks (A10 leans on it) and that 1,280 bytes of stack scrub is
  deep enough (`slh.c` 432-435).
- Timing and power side channels. Faults in the Python layer (a skipped `if`). Two faults at once.
- `wedgie.dev/slhdsasafe`, and how it builds the Safe signature bytes from the two halves.
- `tools/fault_slh.py` and the ACVP vectors in wedgie-pq were not re-run; `t4.py` is my own smaller run.
