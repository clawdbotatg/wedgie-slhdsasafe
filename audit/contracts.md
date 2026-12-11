# Audit: the SLH-DSA both-keys Safe contracts (2026-12-10)

Target: `SlhSigner.sol`, `BothSigner.sol`, `BothSafeFactory.sol` (and `SlhSafeFactory.sol`, old) as deployed.
BothSafeFactory `0xAFC14d51bf3aCf40c3c33409eB29e6265E24729b`, Ethereum and Base. Safe 1.4.1.
Source read at worktree commit `f35c57d`. A model did this (Claude). No person has audited it.

**Verdict: no High, no Medium. The deployed contracts are usable as they are.** No way was found to spend with
one key, with no key, by replay, by front-running, or by a made-up signature. The limits below are rules for
the app and the user, and one design limit (L1) that only new bytecode would lift.

Counts: High 0, Medium 0, Low 4, Info 9.

How things were checked:
- "read" = read only.
- "test X" = a test run here. My tests: `audit-slh/cwork/contracts/test/ZAudit.t.sol`, run on forks of Ethereum
  and Base (Alchemy), `--evm-version osaka`. All passed on both.
- "real node" = an `eth_call` to Alchemy's Ethereum and Base nodes (no fork, no forge EVM). A helper contract
  put in by state override calls the real factory's `make`, then asks the real owner contract. Nothing was sent.
- "mutation" = the source broken on purpose, tests run again (`audit-slh/mut/mut.py`, `Pin.t.sol` left out).

## Findings

| id | Severity | What is wrong | Where | How I know | Fix. New bytecode? |
| --- | --- | --- | --- | --- | --- |
| L1 | Low | **The P-256 half is not tied to the owner contract.** The chip key signs the Safe's bare hash. `curve` is Safe's passkey signer for (x, y, 0x100): the very same contract that owns the user's ordinary wedgie Safes (wedgie-dev `src/safe/eth.ts:122` uses the same verifiers). So a P-256 half is a full signature wherever `curve` is an owner alone. Inside a both-keys Safe it does nothing by itself. But if `curve` is ever added as an owner of that Safe, the P-256 key alone moves the money, and the post-quantum key is out of the picture. | `BothSigner.sol:50` | test `test_z_replay` (curve signer says yes to `h` alone), test `test_z_curve_alone_is_enough_once_added` (after `addOwnerWithThreshold(curve, 1)`, P-256 alone sent ETH) | Now: the app must refuse to add `curve` (or any other owner that is not a both-keys owner) and show red. For good: a BothSigner where the curve key also signs the tied hash. **New bytecode, new addresses, new app.** |
| L2 | Low | **Only one "never" rule is written; the others are not.** The Safe is a plain Safe 1.4.1. Both keys together can do anything, and several things end the both-keys promise for good: enable a module, set a guard, change the fallback handler, add any other owner (an EOA, `curve`, the SlhSigner alone, a 1-of-n), a delegatecall to unknown code (can rewrite owners or the singleton), a non-zero `safeTxGas` (the sender can make it fail and still burn the nonce). The contract docs name only "never `curve` alone", "never swapOwner", "1.4.1 only", "0x100 chains only". | Docs in `BothSigner.sol:15-18`, `BothSafeFactory.sol:29-35`, `SlhSigner.sol:9-15` | read; test `test_z_curve_alone_is_enough_once_added` shows two of them | Write the full list in the README and the contract comments (comments don't change bytecode: `bytecode_hash = "none"`). The wedgie app must show each as red. No new bytecode. |
| L3 | Low | **No way back, twice over.** Lose either key and the Safe is frozen. And the P-256 check has no fallback: if a chain's `0x100` stops being P-256, or on a chain that has none, the Safe can be made at the same address and can never sign. | `BothSafeFactory.sol:42`, `:29` | test `test_z_code_and_no_precompile` (no 0x100: Safe made, a good pair refused). Written in the docs. | By design. A second both-keys owner of another wedgie is the only cover (the docs say so). A fallback verifier needs **new bytecode**. |
| L4 | Low | **A one-key Safe that moved to both keys is still one-key elsewhere.** Its address is tied to its first owner (the old SlhSigner). On any chain where it is not made yet, anyone can make it with the one SLH-DSA key as owner. Money sent to that address there needs only the SLH-DSA key. The same SLH-DSA key also still owns every old one-key Safe that was not moved. | `BothSafeFactory.sol:111-114`, `SlhSafeFactory.sol:22-25` | read; written in the docs | Tell the user in the app: a moved Safe is safe only on the chains where it was moved. Better: make a new both-keys Safe and move the money. No new bytecode. |
| I1 | Info | An SLH-DSA signature is good at every SlhSigner with that key (the one inside BothSigner, the old one-key owner, any copy). Only the hash ties it down: the Safe hash (chain + Safe + nonce) or `slhHash` (chain + owner contract). A hash of one kind equals one of the other kind only by a keccak collision (66-byte and 128-byte inputs). The signer must never sign 32 bytes handed to it. | `SlhSigner.sol:11-13` | read; test `test_z_replay`; written in the docs | Keep the rule in the app. |
| I2 | Info | BothSigner on too little gas answers a clean "no" (not a revert). Never a yes. A whole send is all or nothing; the nonce is never burned. | `BothSigner.sol:54-58` | test `test_z_low_gas_whole_send`: least gas for a yes from the owner about 2.31M (Ethereum), 2.44M (Base), for a whole send about 2.67M and 2.81M; 150 gas levels for the send and 109 for the owner, none said yes early or half-ran | Nothing. Don't cache a "no". |
| I3 | Info | Safe 1.3.0 with this owner: a signed message is good at every 1.3.0 Safe with the same owner. Transactions are fine. | Safe 1.3.0's handler, not these contracts | test `test_z_safe_130_message`. Written in the docs. | The app must refuse Safes older than 1.4.1. |
| I4 | Info | `Made` logs prove nothing. Anyone can call `make` with someone's x and seed. | `BothSafeFactory.sol:47-50` | read. Written. | The app works addresses out itself. |
| I5 | Info | ETH or tokens sent to the owner contract, the SlhSigner or the passkey signer are lost. The first two take no ETH; tokens would sit there for good. Not written. | all three | read | One line in the docs. |
| I6 | Info | **The gas and broken-SHA-256 tests don't test the checks they are named for.** With every `ok := and(ok, staticcall…)` and every `returndatasize` check taken out of SlhSigner (all 18 lines), all 37 tests still pass, `Gas.t.sol` too. The last root compare catches every case the tests try. Also alive: the root compared on 8 bytes instead of 16 (PK.root goes into the digest, so a wrong root fails earlier), BothSigner comparing only the first 4 bytes of an answer, the factory not checking what Safe's factory or the deployer gave back. | `SlhSigner.sol:69-76,103,119,126,150,155,171,179`, `Gas.t.sol`, `BothSigner.sol:57`, `BothSafeFactory.sol:97,106` | mutation: 34 mutants, 23 caught, 11 alive (table below) | The deployed code has every check (its hash is pinned to the chain), so this is about the tests only. I found no input where the checks decide alone: a failed precompile call leaves a wrong value and gas can't make a later call work again. Say so in `Gas.t.sol`, or drop the claim. No new bytecode. |
| I7 | Info | The fork tests say "the chain's own P-256 precompile". They run forge's own EVM with `--evm-version osaka`, so it is revm's P-256, not the node's. | `SlhFork.t.sol:19-23` | read. I asked the real nodes: `0x100` on Ethereum and Base says 1 to a good OpenSSL signature and nothing to a bad one; the whole path (real factory `make`, real owner, a good pair) says yes on its own chain and no on the other chain and for hash^1, on both nodes. | Say "forge's EVM" in the comment, or keep an `eth_call` check. |
| I8 | Info | Stale words. BothSigner's comment says the second key is "today LeanKey". `Both.t.sol` `test_an_slh_safe_moves_to_both` still uses `swapOwner`, which the docs forbid. | `BothSigner.sol:7-9`, `Both.t.sol:351` | read | Comments and tests only. |
| I9 | Info | Strength is the 128-bit level (NIST category 1): 16-byte hashes. And every Safe owner is a 160-bit address: a key whose address equals the owner contract's would pass Safe's ecrecover branch. Both are far out of reach (2^128 hash work; 2^160 classical, about 2^80 quantum steps for the address). | by design | read | Nothing. Know it. |

## Answers to the six questions

**1. SlhSigner = FIPS 205 slh_verify (SHA2-128f / 128s)? Yes.**
- Read line by line against FIPS 205: parameters (`:44`), length `16*(1 + k(a+1) + d(35+h'))` = 17,088 / 7,856
  (`:45`), M' = `00 00 | hash` (`:67-68`), H_msg = MGF1-SHA-256 over `R | PK.seed | SHA-256(R | PK.seed | PK.root | M')`
  with counters 0 and 1 (`:64-76`), digest split 25+8+1 / 21+7+2 bytes with the masks (`:82-86`), compressed
  22-byte ADRS (layer 1, tree 8, type 1, three words) (`:89`), FORS indices MSB first, leaf index `i*2^a + idx`,
  tree height j+1, index halved (`:97-125`), FORS_ROOTS type 4 with the keypair (`:96`), WOTS 32 nibbles + 3
  checksum nibbles (`csum << 4`, read as nibbles 8, 4, 0) (`:136-144`), chain from the digit to 14 with the hash
  address in the last ADRS byte (`:148-152`), WOTS_PK type 1 (`:134`), tree type 2 with keypair 0 (`:159-161`),
  leaf/tree for the next layer (`:176-177`), the root on 16 bytes (`:179`). Nothing differs.
- Run: NIST ACVP, all 84 sigVer and 104 sigGen cases for the two sets, pass (`Acvp.t.sol`). I fetched NIST's
  files at the pinned commit and compared: all 188 are NIST's, byte for byte, none left out.
- Run: `Fuzz.t.sol --ffi` with OpenSSL 4.1.1 and `slh.c`: 40 random keys per set, three good signatures each
  accepted, about 290 (128f) and 840 (128s) changed copies per key refused. This is what covers the `00 00`
  prefix (ACVP stands in for that one hash).
- Accepted but should not be: nothing found. Wrong length is refused before any hashing (30,000 gas test).
  Trailing bytes: refused (exact length). The `fast` flag is in the code, so in the address; the other set's
  signature and length are refused. Solidity's decoder rejects a `sig` that runs past the calldata.
- Malleability: none found. Every signature byte goes into a hash that ends at the root; a changed R changes
  every index. A signer can make many signatures of one hash (fresh R): harmless for a Safe (nonce).
- SHA-256 precompile: every call's success and 32-byte answer are ANDed into `ok` (read: 9 calls, 9 + 9
  checks, none missing). `Gas.t.sol` (empty account, revert, junk, one part broken, low gas) passes, but it
  passes without those checks too (I6): the read is the evidence here, not the test.
- Assembly memory: 1,120 bytes taken from the free pointer; the furthest write is `buf+134` of 160,
  `big+662` of 704, `tmp+192` of 256. Scratch 0..32 for hash output only. Reads of calldata 16 bytes past the
  signature's end are never hashed. Marked memory-safe, and it is.
- Gas: a good 128f check is about 2.3M. The most any input can cost is about 11,500 hashes, near 4.5M
  (worked out, not run). The caller pays. Ethereum's 16.7M per-transaction cap is far above. No griefing found.

**2. BothSigner.**
- Hostile bytes: `abi.decode` reverts or gives two strings. Aliased, swapped, doubled, huge lengths: never a yes
  (test `test_z_replay`, their `Both.t.sol`).
- The answer check is strict: has code, no revert, exactly 32 bytes, exactly the magic word (`:55-57`).
- EIP-1271: Safe 1.4.1 calls the `bytes` form with data whose keccak is the hash (GS027 enforces it: test
  `test_z_check_n_signatures`). 1.3.0: see I3.
- Replay. Other chain: the SLH half fails (`slhHash` has the chain id; real node check). Other owner contract
  with the same SLH key: fails (`slhHash` has the contract). Other owner contract with the same chip key: the
  P-256 half passes, the SLH half fails. Sibling Safe with the same owner: another hash, GS024. Transaction
  hash against signed message: different EIP-712 types, refused both ways. All in test `test_z_replay` and
  their `SlhFork.t.sol`.
- The P-256 half alone: nothing in a both-keys Safe. See L1 for where it is enough.

**3. BothSafeFactory.**
- Front-running: a stranger made every piece first, in a bad order (owner before its SLH signer). `make`
  returned the same owner and Safe, no revert (test `test_z_setup_and_front_run`).
- Address: the Safe's address commits to the whole initializer and the singleton; the owner's to both signer
  addresses; each signer's to its key and code. Other setup data lands on another address (same test).
  `setup` can't run twice (GS200).
- The made Safe, read from storage: SafeL2 1.4.1 singleton, one owner, threshold 1, no module, no guard,
  the 1.4.1 handler (same test; real node: version, one owner, threshold 1).
- No 0x100: L3. Reorg: every address is the same when made again, by anyone.
- Griefing: none found. Nothing in `make` or `ensure` can be made to revert by making a piece first.

**4. Safe 1.4.1 with a contract owner (v = 0).** Offsets into the static part: GS021. Length past the end:
GS023. Data not matching the hash: GS027. The approved-hash door (v = 1): GS025, and the owner contract has no
way to call `approveHash` or to be `msg.sender`. Extra bytes after the pair inside Safe's blob change nothing.
Threshold 1 with one contract owner works. Add then remove works with the real factories (their
`test_one_key_safe_adds_then_removes`, passed on both forks). Test `test_z_check_n_signatures`.

**5. What a user must never do.**

| Rule | Written in the contract docs? |
| --- | --- |
| Never make `curve` (the passkey signer) an owner of the same Safe by itself | Yes (BothSigner, BothSafeFactory) |
| Never use the SlhSigner as an owner alone | Yes (SlhSigner) |
| Never swapOwner to move a Safe; add, then remove | Yes (BothSafeFactory.ensure) |
| Never use it with a Safe older than 1.4.1 | Yes (all three) |
| Never send money to the Safe's address on a chain without P-256 at 0x100 | Yes (BothSafeFactory) |
| Never trust a `Made` log | Yes (BothSafeFactory) |
| Never let the SLH-DSA key sign 32 bytes it did not build | Yes (SlhSigner) |
| Never add any other owner that is weaker (an EOA, a 1-key signer) | **No** (L2) |
| Never enable a module, set a guard or change the fallback handler without knowing it can bypass both keys | **No** (L2) |
| Never sign a delegatecall to code you can't read | **No** (L2) |
| Never sign a non-zero `safeTxGas` you did not choose | **No** (L2) |
| Never send ETH or tokens to the owner or signer contracts | **No** (I5) |
| A moved one-key Safe: never send to it on a chain where it was not moved | Yes (ensure), worth saying in the app (L4) |

**6. The tests' claims.**
- Pinned hashes: the factory code on Ethereum and Base hashes to `0xcf7baac2…5c89` (both-keys) and
  `0x7cf47661…f6f4` (one-key) on both chains (asked with `cast code`), the same as `Pin.t.sol` and as a fresh
  build here. Test `test_z_code_and_no_precompile` (cancun build, both forks): the SlhSigner and BothSigner
  that the real factory makes have the same runtime code hash as a local build, and sit at the CREATE2
  address of the local creation code. So the ACVP and fuzz tests ran the bytes that are on chain.
- Safe's contracts at the constants: same code on both chains; SafeL2 says 1.4.1; the passkey factory's
  singleton is `0x4E27b513…CA50` on both. Their bytes were not compared with Safe's source.
- Mutations (34, `Pin.t.sol` left out because it catches any byte change):

| Mutant | Result |
| --- | --- |
| SlhSigner: trailing bytes accepted (`!=` to `<`) | caught (ACVP "too large", `test_wrong_length`) |
| SlhSigner: one message bit not signed | caught |
| SlhSigner: no `00 00` prefix | caught |
| SlhSigner: tree index not masked | caught |
| SlhSigner: checksum digits forced to 15 | caught |
| SlhSigner: WOTS chain address without the layer | caught |
| SlhSigner: FORS address without the keypair | caught |
| SlhSigner: legacy form says yes to anything | caught |
| SlhSigner: root compared on 8 bytes | **alive** |
| SlhSigner: chain hash result ignored | **alive** |
| SlhSigner: FORS root hash result ignored | **alive** |
| SlhSigner: first digest hash, `returndatasize` unchecked | **alive** |
| SlhSigner: tree hash, `returndatasize` unchecked | **alive** |
| SlhSigner: `ok` set back to 1 after the digest | **alive** |
| SlhSigner: all 9 call checks and all 9 size checks removed | **alive** |
| BothSigner: either key is enough (`||`) | caught |
| BothSigner: PQ key asked about the raw hash | caught |
| BothSigner: `slhHash` without the chain | caught |
| BothSigner: `slhHash` without the contract | caught |
| BothSigner: answer length unchecked | caught |
| BothSigner: a revert with the magic bytes counts | caught |
| BothSigner: curve key not asked | caught |
| BothSigner: PQ key not asked | caught |
| BothSigner: legacy form doesn't hash the data | caught |
| BothSigner: no `code.length` check | alive (same behavior: an empty answer fails the length check) |
| BothSigner: only the first 4 bytes of the answer compared | **alive** |
| Factory: no fallback handler | caught (fork, address differs from the real one) |
| Factory: a fallback P-256 verifier | caught (fork) |
| Factory: `put` without "there already" | caught (fork) |
| Factory: `make` without "there already" | caught (fork) |
| Factory: threshold 0 | caught (fork) |
| Factory: salt ignores n | caught (fork) |
| Factory: Safe factory's answer unchecked | alive (never differs in practice) |
| Factory: `put` result unchecked | alive (never fails in practice) |

## What held up

- The verifier matches FIPS 205 on every step, and NIST's own vectors plus an outside signer (OpenSSL) agree.
- Both keys are always needed. One key, the halves swapped, one blob as both, another chip key, the SLH half
  over the raw hash, one bit off: all refused, on forks of both chains.
- The SLH half is tied to the chain and the owner contract. Checked on the real nodes too.
- The factory can't be front-run, griefed or tricked into another setup. Every address comes from the keys.
- Low gas, a broken SHA-256, hostile ABI bytes: never a yes.
- What is on chain is this source. The docs' main warnings are true and each was shown by a test.
- Safe 1.4.1's contract-signature path does what the design needs (GS021/022/023/024/025/027).

## Not checked

- The wedgie app, `slh.c`, the web page, the firmware: not in this audit. L1, L2 and I1 lean on them
  (the app must build every hash itself, show the Safe's address, and mark owner changes red).
- Safe's own contracts (Safe 1.4.1, proxy factory, handler, passkey signer v0.2.1) against their source. I
  read the passkey signer's source from Safe's repo and ran its code on forks; I did not match bytes.
- The compiled bytes of SlhSigner instruction by instruction. Trust rests on tests of the same bytes (hash
  pinned to the chain), not on a trace.
- solc 0.8.28 via-IR compiler bugs beyond the known list (none of the listed ones touch this code).
- The worst-case gas (about 4.5M) is worked out, not run: a real worst-case signature can't be made to order.
- Chains other than Ethereum and Base.
- FIPS 205's own security proof, side channels, fault attacks on signing.
