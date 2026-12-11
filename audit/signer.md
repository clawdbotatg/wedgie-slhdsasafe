# Audit: the SLH-DSA signer (`mp/slh/slh.c`), 2026-12-10

Target: `pq/mp/slh/slh.c` at commit `14576f7`. The module the app ships (`wedgie-slhdsasafe/slhdsasafe_slh.mpy`) is
byte for byte `pq/mp/slh/slh.mpy`. My own ARM build of the source (`-Os`, cortex-m0plus) has the same stack frames
as the shipped object (`build-armv6m/slh.o`), function by function.

Line numbers are `slh.c` unless a file is named. My tests are in
the reviewer's own work folder (not kept).
Nothing in `pq/` or the app was changed.

**Counts: High 0, Medium 1, Low 7, Info 7.**

No way found to get a wrong signature out with one fault in a computation or in the state. No FIPS 205 error found.

## Findings

| id | Severity | What is wrong | Where | How I know | Fix |
| --- | --- | --- | --- | --- | --- |
| S1 | Medium | `digits()` is the one piece every check shares. The signer (`wots_sign`), the step's re-open (`wots_open`) and the new whole-signature check (`slh_vlayer`, through `wots_open`) all call the same 72 bytes of code. `slh_begin`'s root check does not use it. A native module's code sits in RAM. A lasting flipped bit there (not a flip in one computation) gives WOTS signatures with a wrong checksum or wrong digits at all 22 layers. Every step passes, the whole-signature check passes, the bytes are sent. A real verifier refuses them, but they are out. With any earlier good signature (the top layers' keys always sign the same roots) that is two values under one-time keys: a forgery of the key. Impact: the key. Chance: very low (a lasting flip in 72 of 7,147 bytes). It is the only single flipped bit I found that beats all three checks. | 258-266, used at 302 and 326; `slh_vlayer` 757 | Proved by running `t_misc.py` part F. A copy of slh.c with the checksum changed three ways, signer and checks alike: every step passed, the on-device whole check said good, OpenSSL said bad, 22 of 22 layers gave other checksum chains. That the code is in RAM: read only (MicroPython loads native code to the heap), not checked on a wedgie. | Give the readers their own digits code, written another way (sum the nibbles, then 480 minus the sum), used by `wots_open`. Then a change in either one is a mismatch. Also a known-answer check of both in `slh_begin` (one fixed 16-byte input, 35 fixed digits). |
| S2 | Low | Two faults sign an all-zero root with a real layer-0 key. After `slh_begin`, `root` and `root2` are both zero, so `same(root, root2)` already passes. Only `fors`/`fors2` hold `slh_layer` back. Both set to k: layer 0 signs 16 zero bytes. All digits are 0, so the 32 message chains come out as the secrets themselves. | 611 (the check), 405-424 (`set_up` leaves both zero), 438-442 | Proved by running `t_misc.py` part C: `slh_layer` returned 21, signed, 34 of 35 chains differ from the real signature, same auth path. Needs two flipped bytes, so outside the one-fault design. | In `set_up`: fill `root` with 0x00 and `root2` with 0xFF. They can then agree only after the last FORS tree writes both. One line. |
| S3 | Low | `scrub()` does not reach the deepest frames for 128s. `xmss_node` is 208 bytes a level on the chip. 128s goes 10 levels: 2,080 + 328 (chain, thash, compress) = 2,408 bytes. FORS in 128s: 13 x 88 + 288 = 1,432. scrub clears 1,288. `thash`'s block (the chain value going in, the WOTS secret at the start of a chain) and `compress`'s words are left on the stack. The app only uses 128f, but `root(st, 0, ...)` and `begin(st, 0, ...)` are exported. | 426-435; `xmss_node` 348-359; `thash` 194-214 (never wipes `blk`, `h`) | Read of the shipped object (`slh_o.dis`: `xmss_node` push 20 + sub 188, `compress` 168, `thash` 120, `chain` 40, `fors_node` 88) and my own ARM build with `-fstack-usage` (`slh_arm.su`), same numbers. Not run on a chip. | Drop 128s from the device build (S4), or wipe `blk` and `h` in `thash` and `w` in `compress` themselves so nothing depends on depth. If scrub stays: 2,560 bytes. |
| S4 | Low | The generic `begin(state, set, ..., msg, out)` is still exported. It signs any bytes (no 00 00 prefix) in either set with the same seeds. N4's fix added `begin_hash`, it did not remove this. The root check stops a 128s signature under the 128f root, but `root(st, 0, ...)` hands out the 128s root and `begin` then takes it. The two sets share WOTS keys (same addresses, same PRF), so one 128s signature next to 128f ones breaks one-time keys (F14). | 953-962, 1074; `py_root` 945-950 | Proved by running `t_misc.py` part B: set 0 with the 128f root refused, set 0 with the 128s root started. Key sharing: read only. | In the device build: no `begin`, and `root` without a `set` argument (128f only). Keep them under `SLH_HOST` for the tests. |
| S5 | Low | The 128f stack margin is thin and the comment is wrong. Deepest 128f path: 4 x 208 + 40 + 120 + 168 = 1,160 bytes. scrub covers 1,288. The comment says "well under 1 KB". 128 bytes spare: an interrupt taken at the deepest point saves registers past the wiped part, and a compiler change can use the rest. | 426-428 | Read of the shipped object and my ARM build. | Same as S3: wipe in `thash`/`compress`, or scrub 2,048. Fix the comment. |
| S6 | Low | Buffer lengths are minimums. `buf(o, 16, ...)` takes anything 16 bytes or longer and reads the first 16. An app bug that passes the whole 64-byte secret as both `sk_seed` and `sk_prf` signs with SK.prf = SK.seed and nothing says so. | 921-928, used at 946, 956, 988, 1003 | Read only. | Exact lengths (`!= 16`) for sk_seed, sk_prf, pk_seed, pk_root, r. |
| S7 | Low | No alignment check on the state buffer. `slh_t` has 32-bit fields and the code loads them as words. A Cortex-M0+ faults on an unaligned word load. A state that is a memoryview at an odd offset crashes the wedgie in the middle of a signing (fails closed, but the secret stays in RAM until power off). The app's `_blocks` gives aligned slices (size 456, offsets 0 and 456). | 929 (`STATE`) | Read only (not run on a chip). | In `STATE`: `ValueError` when the address is not a multiple of 4. |
| S8 | Low | The app holds the secret longer than it needs. `p` (SK.seed, SK.prf) is wiped after `_sign_checked` returns: after all 22 layers and the whole read-back check. The C code copies what it needs in `begin_hash` and never reads `p` again. | `slhdsasafe.py` 330-332, 1160-1161; make_key 384, 394 | Read only. | Wipe `p` right after `S.begin_hash` returns (inside `_sign_checked`). |
| S9 | Info | A lasting change to how FORS secrets are made gives a second valid signature of the same message, and no check can see it (it is valid). The layer-0 key then signed two values. On the shipped build this needs two code sites changed (`fors_secret` is inlined in `fors_node` and in `py_fors`), so one flipped bit is caught. A lasting flip in `K`, `IV` or the WOTS path is caught by `slh_begin`'s root check. A lasting flip in `SETS` is caught by the app's fixed sizes (33, 112, 608). | 361-365 | Proved by running `t_persist.py`: both signatures taken by OpenSSL, same R, 34 of 35 layer-0 chains differ. The two-sites part: read of the object. | A FORS check value saved beside the public key (the root of FORS tree 0 of key pair 0), worked out again in `begin`. Or accept it. |
| S10 | Info | `out` may overlap the state and nothing checks. | 549, 608 | Proved by running `t_misc.py` part E and `t_alias.py`: every overlap, all 33 FORS trees then layer 0. It always refused, or signed the right root. No wrong value signed. | Refuse an `out` that overlaps the state. |
| S11 | Info | `slh_begin` reads `sk_seed`, `pk_seed` and `msg` from the caller more than once (root check 469, `set_up` 475, HMAC, both digests). A flip in the caller's copy, between reads: it signs under seeds the root check never saw. It fails closed: the top layer does not come out as `pk_root`, and no real one-time key signs a wrong value. | 465-541 | Read only. | Copy the seeds once into the state. Check from that copy; sign from that copy. |
| S12 | Info | A glitch while `begin` works the root out is reported as "the chip's key is not the saved one: its seed was rewritten". A fault and a changed key look the same. | 470-474; `slhdsasafe.py` 1182-1185 | Read only. | Try `begin` once more before saying the key changed. |
| S13 | Info | The signature file is emptied, not erased. `_empty_sig` truncates `sig.bin`; the flash blocks keep the bytes. A signature that failed only the last check would still be on flash, which an RP2040 lets anyone with the board read. Someone with the board can also ask the chip for the key (AUDIT.md weak spot 1), so this adds little. | `slhdsasafe.py` 300-306 | Read only. | Overwrite the file with zeros before truncating when a check failed. |
| S14 | Info | `tools/fault_slh.py` flips hash outputs and state bytes only (C5 says so). Not covered: locals, skipped calls, the caller's buffers, lasting code changes. | `tools/fault_slh.py` | My `t_hooks.py` adds 12 kinds of local fault, 6,615 runs: flipped digit, skipped or short chain, flipped secret, flipped address, flipped FORS index. 0 wrong parts left a step. | Add the hooks to the repo's test. |
| S15 | Info | No defence against power analysis. `prf` hashes a known address with SK.seed in one block; one signature gives about 17,000 such hashes. Known attack on SPHINCS+. Needs a probe on the board while it signs. AUDIT.md says side channels are not handled. | 217-237 | Read only. | None cheap. Say it in the docs. |

## The six questions

**1. FIPS 205.** Correct for both sets. NIST ACVP: keyGen 20 of 20, deterministic sigGen 52 of 52 byte for byte
(`tools/acvp_c.py`, run). OpenSSL 4.1.1 takes the signatures and refuses a flipped one (`tools/check_slh.py`, run).
The "test" context: OpenSSL with context `test` takes it and with no context refuses it; the plain form the other
way round (`t_misc.py` part A). Read and agreed: the 22-byte ADRS (178-186), the digest split and masks for 54 and
63 tree bits (495-524), the FORS index bits (567-570), the WOTS checksum (258-266), PRF_msg as HMAC with PK.seed
as opt_rand (476-491), H_msg as MGF1 (498-512), the 00 00 and 00 04 "test" prefixes (970-984).

**2. One-time keys under faults.** One fault in a computation or one flipped state bit: nothing wrong left a step.
Why it holds: each step checks the bytes in `out` as a verifier would, from the second copies only, against a root
worked out again from nothing (or `pk_root` at the top). A fault in the making is seen by the check. A fault in the
check leaves a right part. A flip that lasts in the state is caught by `sound()` at the end of the step (587, 652).
Run: the repo's test, 3,000 faults (2,133 found, 867 no change, 0 reached the last check), and my 6,615 local
faults, 0 leaks. Out-of-order and repeated calls are refused. The checker's state can't sign (`fors2` stays 255) and
the signer's state fed to `check()` is refused at the next step (`t_misc.py` part D).
The new verifier is correct: it agrees with NIST on all 84 sigVer cases (both sets, too long, too short, changed
message, R, FORS, hypertree) and takes all 104 NIST signatures (`t_basic.py`). It takes exact lengths only. It
shares `digits()` with the signer (S1), and `thash`, `climb`, `wots_open`. Nothing in the steps changed with it
(diff against `f4c250e` read). Weaker than before: only S8 and S13.

**3. The root check in `slh_begin`.** Every one-bit-wrong root, PK.seed and SK.seed refused, 384 of 384, with the
state and `out` zero after (`t_misc.py` part B). The compare has no early exit. A skipped compare (one fault) lets a
wrong root in: the digest is then one no verifier asks for, every WOTS key still signs a true root, and the top
layer fails. Wipes on both paths are right. See S11 and S12.

**4. Secrets.** SK.prf: `pad` and the hash state in `slh_begin`, wiped at 536-538; never read on the refused path.
SK.seed: the state (two copies), wiped on every fault, after the last layer, by `slh_root`, and by `wipe()`. Not
wiped when a wrapper raises "out of order" or "too short" or a buffer error: the app's `finally` does it
(`slhdsasafe.py` 389-395, 1187-1201). PRF outputs: `prf` wipes its block and state; callers wipe `x`, `sk`, `dg`.
Chain values under signed digits: `thash`'s block and `compress`'s frame are not wiped where they are; scrub does
it, in reach for 128f (S5), out of reach for 128s (S3). No MicroPython exception is raised while a secret is in a
C frame: every `buf()` runs before the core call. Alignment: S7. Overlap: S10. Minimum lengths: S6.

**5. The Python API.** `set` must be 0 or 1. The hash must be 32 bytes. `i` must be the next tree. A step on a wiped
or all-zero state is refused. Part sizes are checked against the buffer the caller gave. Open: S4, S6, S7.

**6. Deterministic signing.** The same message signs with the same keys every time, so a wrong part plus a retry is
the classic attack. Added randomness would not fix that: the upper layers' keys sign the same roots whatever R is.
What stops it is the double work, and it holds for one fault. Left open: S1 (one lasting flip in shared code) and
S2 (two faults). A flipped R alone gives another valid signature and is harmless.

## What held up

- FIPS 205 for 128f and 128s, against NIST and OpenSSL.
- One-fault safety of every WOTS key and FORS secret, in the repo's test and in mine.
- The whole-signature verifier: matches NIST's sigVer, exact lengths, can't be used to sign.
- The root check in `slh_begin`, and its wipes.
- F5, F6/N1, F10, N3 (128f only), N5, C1, C2, C3, C4: each fix is in the code and does what it says. N4 is half done (S4).
- The shipped `.mpy` is this source (same file as the repo's build; frames match my build).
- The app calls the steps in order, checks the whole signature from the file before sending, and wipes in `finally`.

## Not checked

- Nothing was run on a real wedgie or the virtual RP2040. Stack depths are from the ARM object, not measured.
- That native code is in RAM on the wedgie's firmware (S1 rests on it).
- Which single bit flips in the real ARM code of `digits()` give a wrong checksum quietly: I changed the logic, not the bytes.
- Skipped instructions in general, and two faults at once beyond S2.
- Power and EM side channels (S15). Timing: only that `same()` has no early exit and chain lengths depend on public digits.
- The firmware around it: interrupts, Ctrl-C handling (`kbd_intr(-1)` is set in `boot.py`, not looked at further), the heap sweep in `done()`.
- The chip's derive, the contracts, the page, the transaction reader.
- A rebuild of `slh.mpy` from source (no MicroPython tree on this Mac).
