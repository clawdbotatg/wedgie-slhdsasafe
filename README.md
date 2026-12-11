# SLH-DSA Safe Signer

A wedgie app that signs Safe transactions with a post-quantum key on the NIST standard: SLH-DSA-SHA2-128f
(FIPS 205). Hashes only (SHA-256).
**A test. No human audit (four model reviews: `AUDIT.md`). Small money only.**

Use it at [wedgie.dev/slhdsasafe](https://wedgie.dev/slhdsasafe). The plan: [wedgie.dev/pq](https://wedgie.dev/pq).
The contracts and the signer's C source: [wedgie-pq](https://github.com/clawdbotatg/wedgie-pq) (`mp/slh`).

The default is the other app, [PQ Safe Signer](https://github.com/clawdbotatg/wedgie-pqsafe) (leanSPHINCS, the
Ethereum Foundation's). A wedgie runs one of the two at a time.

|  | SLH-DSA Safe Signer | PQ Safe Signer |
|---|---|---|
| Scheme | SLH-DSA-SHA2-128f, the NIST standard | leanSPHINCS |
| Signature | 17,088 bytes | 5,646 bytes |
| A send, both keys | about 2.9M gas | a few hundred thousand |
| Signatures a key is good for | no limit | 340,000 |
| The check on chain | our code (`SlhSigner.sol`) | the Ethereum Foundation's |
| Making the key | about a minute | 3 minutes |

## What it does

- Makes a key from a seed in the secure chip (Trust M, data slot 9). The seed never leaves the chip and is
  locked there for good.
- The key is started on the wedgie: "No key yet", press green, it asks, green makes it. A new key signs a test
  message and checks it before it is saved.
- A Safe needs two keys: this one and the chip's own P-256 key (Safe Signer's, if the wedgie has one). The
  Safe's owner is [`BothSigner`](https://github.com/clawdbotatg/wedgie-pq/blob/master/contracts/src/BothSigner.sol).
  A copy of the SLH-DSA key, or a fault in its check on chain, moves nothing without the chip. A quantum
  computer that breaks P-256 still needs the SLH-DSA key. One green press signs with both.
- Works out every hash it signs itself, from the transaction it shows. No request signs a hash handed to it.
- Says what the transaction does with Safe Signer's own reader: the same ERC-7730 descriptors, each proven
  against roots built into the app.
- Signs in about 25 seconds. The signer checks every part twice as it makes it. The whole signature is then
  kept on the wedgie, read back and checked the way the contract checks it. Only then is it sent.
- Nothing red on the pages: press green. A small red line: hold green 3 seconds. A red page (it can't read the
  call, a delegatecall, an unlimited approval, a gas refund): hold green 6 seconds.
- It warns, it never refuses. Red says no on every page.
- Every page says the chain and the nonce.
- Its questions are black, so they can't be taken for Safe Signer's white ones.

## Know

- Lose the wedgie, or either key, and the Safe is frozen for good. There is no backup.
- The key is PQ Safe Signer 12's (the same labels on the same seed), so a Safe made with version 12 is found
  again at wedgie.dev/slhdsasafe. PQ Safe Signer 14's leanSPHINCS key is another key from the same seed.
- For Safe 1.4.1 and later only.
- `SlhSigner`, `BothSigner` and `BothSafeFactory` are ours. No human audit; a model review found no High or Medium (`audit/contracts.md`).
- Nothing is saved but the public keys (`/saves/slhdsasafe/`). An install or update never touches them.

## Files

- `slhdsasafe.py`: the app. `slhdsasafe_addr.py`: the owner contract's address, worked out on the wedgie.
- `slhdsasafe_slh.mpy`: the signer, built from wedgie-pq `mp/slh/slh.c` (`-Os`).
- `slhdsasafe_read`, `_7730`, `_8362`, `_book`, `_wire`, `_roots`, `_icons`, `_blockie`, `_key`: Safe Signer's
  reader and key code, copied by `tools/sync.py`. Never edited here.
- After an edit: `uv run --with mpy-cross==1.29.0.post2 python3 tools/sync.py --build`.

## Tests

- `python3 tools/test_ask.py`: every question fits its screen.
- In wedgie-dev: `node tools/pqreal.mjs --slh --app <this checkout>` (a virtual RP2040 with a software Trust M:
  the key started on the wedgie, six transactions, no memory error).
- In wedgie-pq: `tools/acvp_c.py` (NIST's vectors), `tools/fault_slh.py`, `contracts/test/SlhFork.t.sol`.

MIT.
