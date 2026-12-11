# Audit, 12-10

Four model reviews of version 1 (Claude, one each): the signer, the contracts, the keys and signing, the screens.
Not a human audit. The full reports: `audit/`.

No review found a way to sign something the person did not see and press for.
The contracts on Ethereum and Base are usable as they are (no High, no Medium).

## Fixed in version 1

| Finding | Was | Now |
| --- | --- | --- |
| screen S1, S2 (High) | A module, spending rules or a recovery guardian could be added with no red page. Any of them can take the Safe. | Red page, hold 6 seconds: a module, a guard, a fallback handler, any call to the Safe's spending rules or their factory, any call to a recovery module. In a batch too. |
| screen S4 | Removing this wedgie's owner, or changing how many must sign, had no red. | Removing this wedgie: red page. The count: a red line, hold 3 seconds. |
| signer S1 | The signer and its checks shared one small routine (the digits). A lasting fault in it passed every check. | The check has its own routine, written another way. A broken one stops at the first layer. |
| signing F4 | A failing flash could skip the wipes after signing. | The wipes always run. |
| contracts L1 | Adding the chip key's own contract as an owner lets that key sign alone. | It is a new owner that is not this wedgie's: red page. |

## Open

- **signing F1 (Medium):** the saved files (public key, owner address, chip key) are believed at start. Another app on the
  wedgie could rewrite them. With both keys that only breaks signing. Fix planned: work them out from the chip at start.
- **signing F2 (Medium):** the chip key signs the plain Safe hash, as it does for Safe Signer. The wedgie shows the Safe
  and the transaction, so nothing unseen is signed. A full fix needs a new owner contract (new addresses).
- **screen S3, S5, S6, S7 (Medium):** some "can't read it" lines ask for 3 seconds, not 6. A named address is never red.
  The wedgie doesn't work out which Safe is its own. These are in the reader shared with Safe Signer.
- The Low and Info items: see `audit/`.
- Side channels (power, timing with a probe on the board) are not handled.
