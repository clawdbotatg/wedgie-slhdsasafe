# SLH-DSA Safe Signer: signs Safe transactions with a post-quantum key on the NIST standard: SLH-DSA-SHA2-128f
# (FIPS 205). Hashes only (SHA-256). No signature limit, nothing to count.
# A test: small money only. The page: wedgie.dev/slhdsasafe. The contracts and the signer's C source:
# github.com/clawdbotatg/wedgie-pq (mp/slh). The other choice, and the default: PQ Safe Signer (leanSPHINCS).
#
# The key: 64 bytes the secure chip (Trust M) derives from a seed in its data slot 9 (two derives, the labels
# "slh-dsa safe owner 0 a" and "... b": PQ Safe Signer 12's, so its Safes are this key's). The seed never leaves
# the chip and is locked there for good. The derived key is in this wedgie's memory while it signs, then wiped
# (done()). Saved (/saves/slhdsasafe): the public key (pk), and the last signature while it is checked (sig.bin,
# nothing secret).
# A Safe's owner needs both keys: this one and the chip's own P-256 key (wedgie-pq BothSigner).
# The signer checks every part twice as it makes it (slh.c). The whole signature is then kept on the wedgie
# (sig.bin), read back and checked the way the contract checks it, and only then sent: no byte of a signature
# that does not check ever leaves.
#
# Its questions are black, not white, so they can't be taken for Safe Signer's.
# It works out the Safe transaction hash itself from the fields it is sent.
# What a transaction does is read by Safe Signer's own reader (slhdsasafe_read, slhdsasafe_7730, ...: copies made by
# tools/sync.py, never edited here): the same ERC-7730 descriptors, proven against the same roots (slhdsasafe_roots).
# It warns, it never refuses (Austin, 11-30). Nothing red: one press per page. A small red line (not audited,
# ETH with a call, an unknown chain): hold green 3 seconds on the last page. A red page (can't read it, a
# delegatecall, an unlimited approval, a gas refund): hold green 6 seconds. Nothing is ever under the buttons.
#
# USB (one JSON line each way; everything else goes to the slot, so hello/shot/jobs still work):
#   {"id":1,"type":"pq_key"} -> {"id":1,"type":"pq_key","pk":"<64 hex: PK.seed, PK.root>"} (pk null: no key yet)
#   {"id":2,"type":"pq_make"} -> asks, makes the seed if the chip has none, locks it for good, works the key out,
#     signs a test message with it and checks it (about a minute), then pq_key ("locked": true).
#     Or {"type":"refused"}. The same is started on the wedgie itself: green on "No key yet" (it then sends a
#     pq_key with no id).
#   {"id":3,"type":"pq_lock"} -> a key from before version 6: asks (hold 3 s), locks its secret in the chip for
#     good -> {"type":"pq_lock","locked":true}. Already locked: the same answer, no question.
#   {"type":"pq_clear","at":0,"n":<bytes>,"hex":".."} (or "raw": k and k bytes after the line) -> {"type":"pq_clear",
#     "have":n}: the next transaction's clear-signing bundle, in pieces (Safe Signer's safe_clear).
#   {"type":"pq_data","at":0,"hex":".."} -> {"type":"pq_data","have":n}: its data in pieces, when it's long; the
#     pq_sign then says "data":"@".
#   {"type":"pq_review","round":n,"registry":"..","root":"..","signature":".."} -> {"type":"pq_review","round":n}:
#     a signed clear-review round (Safe Signer's safe_review).
#   {"id":3,"type":"pq_sign","tx":{"chainId":1,"safe":"0x..","to":"0x..","value":"1000","data":"0x","operation":0,
#     "safeTxGas":"0","baseGas":"0","gasPrice":"0","gasToken":"0x..","refundReceiver":"0x..","nonce":0}}
#   -> on a real green press: lines '@sig "<hex>"' (the 17,088-byte signature, in order), then
#      {"id":3,"type":"pq_sig","safeTxHash":"0x..","pk":"..","bytes":17088}
#   -> {"id":3,"type":"refused"} (red, or no answer in 2 minutes) or {"type":"error","error":".."}
#   Both keys (version 8): the chip's P-256 key (Safe Signer's own: KEY2, locked for good) signs too, and a Safe
#   whose owner is wedgie-pq's BothSigner needs both. pq_key, pq_make and hello carry "curve": {"x","y"} or null.
#   pq_make makes the P-256 key too when the chip has none (it asks). A pq_sign with "both": true signs with
#   both: the P-256 key signs the Safe tx hash as a WebAuthn message (as Safe Signer does), the post-quantum key
#   signs keccak256(DOMAIN, chainId, the owner contract, the Safe tx hash) (BothSigner.slhHash). The pq_sig then carries "curve":
#   {"r","s","authenticatorData","clientDataFields"} and "slhHash".
#   hello answers also carry "pq": the public key or null, "pq_scheme": "slh-dsa-sha2-128f", "pq_owner": its owner contract's address or null,
#   "pq_clear": the clear-signing data it trusts, "pq_chunk", "pq_raw": hex chars and raw bytes per piece,
#   "pq_review": the review round saved.
import sys, select, json, time, gc, binascii
import lcd as L
import wedgie as W
import save
import ui
from ui import WHITE, INK, MUTED, GREY, GREEN, GREEN_D, RED

FW = "slhdsasafe-1"
ASK_MS = 120000
SIG = 17088
SCHEME = "slh-dsa-sha2-128f"
# PQ Safe Signer 12's labels, kept: its key and its Safes are this app's. leanSPHINCS (PQ Safe Signer 14) uses
# another label on the same seed, so one wedgie has both keys and they never mix.
LABEL_A = b"slh-dsa safe owner 0 a"
LABEL_B = b"slh-dsa safe owner 0 b"
FORS, LAYERS = 33, 22   # the parts of a 128f signature after R: 33 of 112 bytes, then 22 of 608
# as Safe Signer's: the reader says a chain's name and its coin from these
CHAINS = {1: "Ethereum", 10: "Optimism", 56: "BNB Chain", 100: "Gnosis", 137: "Polygon", 146: "Sonic", 999: "HyperEVM",
          4663: "Robinhood", 5042: "Arc", 8453: "Base", 9745: "Plasma", 42161: "Arbitrum", 42220: "Celo",
          43114: "Avalanche", 84532: "Base Sepolia", 11155111: "Sepolia"}
NATIVE = {56: "BNB", 100: "XDAI", 137: "POL", 146: "S", 999: "HYPE", 5042: "USDC", 9745: "XPL", 42220: "CELO",
          43114: "AVAX"}
DOMAIN = binascii.unhexlify("47e79534a245952e8b16893a336b85a3d9ea9fa8c573f3d803afb92a79469218")
SAFE_TX = binascii.unhexlify("bb8310d486368db6bd6f849402fdd73ad53d316b5a4b2644ad6efe0f941286d8")
BOTH_DOMAIN = binascii.unhexlify("1cc5aff5f16cbaebd16e1a5896134bf4a78dd2f0b7c8a9b9560e9eeef201c686")   # keccak256("wedgie-pq BothSigner v1")
RP_ID = b"wedgie.dev"   # the P-256 half is a WebAuthn message, as Safe Signer's
FIELDS = '"origin":"https://wedgie.dev"'
CHUNK = 500             # hex chars per piece. Was 2000: the firmware's line reader copies a whole line, and after
                        # a signing no heap had 2 KB in one piece for it: the app died reading the next bundle
                        # (tools/pqreal.mjs, 12-09). A 560-byte line fits where that one did not.
RAW = 4096              # bytes per raw piece
MAX_DATA = 8000         # bytes of tx data
LINE_DATA = 4096        # bytes of it a pq_sign line may carry itself
CLEAR_BUF = 6600        # the bundle's block, taken at start while the heap is whole (Safe Signer's lesson)
CLEAR_MAX = 10000
BIG = "big"             # a line kind: big text
ADDR = "addr"           # a line kind: an address in full, its blockie beside it
ROOM = 94               # px of lines a page has, under the Safe and the title


# ---- what the reader takes from its app (Safe Signer's safe.py has the same) ----

def coin(tx):
    """The chain's coin, or "coins" on a chain this app has no name for: never ETH by guess (the reader's pages
    use this too)."""
    c = tx["chainId"]
    return NATIVE.get(c, "ETH") if c in CHAINS else "coins"


def unhex(s):
    s = str(s or "")
    if s[:2] in ("0x", "0X"):
        s = s[2:]
    if len(s) % 2:
        raise ValueError("odd hex")
    return binascii.unhexlify(s)


def word(n):
    return n.to_bytes(32, "big")


def aword(a):
    return bytes(12) + unhex(a)


def short(a):
    return a[:6] + ".." + a[-4:]


def amount(n, dec):
    """n / 10**dec, cut (not rounded) to 6 decimals, or to 4 digits past the zeros when under 1 (0.0009026)."""
    s = "-" if n < 0 else ""
    n = abs(n)
    if not dec:
        return s + str(n)
    w, f = divmod(n, 10 ** dec)
    f = ("%0" + str(dec) + "d") % f
    k = 6 if w else max(6, len(f) - len(f.lstrip("0")) + 4)
    f = f[:k].rstrip("0")
    return s + ("%d.%s" % (w, f) if f else str(w))


def hx(b):
    return "0x" + binascii.hexlify(b).decode()


d = None
keys = None
_poll = None
key = None          # the public key, 64 hex (PK.seed, PK.root), or None
curve = None        # the chip's P-256 key, {"x": "0x..", "y": "0x.."}, or None: with it a Safe's owner needs both
signer = None       # owner again, for the reader (slhdsasafe_book.name reads "signer": it then says "THIS wedgie").
                    # PQ Safe Signer 14 had no such name, so no owner change ever said whose it was (audit 12-10, A1)
owner = None        # the owner contract's address, "0x.." checksummed (slhdsasafe_addr.py), or None: what owns a Safe.
                    # With a P-256 key it is the one that needs both keys; without, the post-quantum key's alone
locked = False      # its secret is locked in the chip for good (what was saved when it was locked)
note = ""
dirty = True


# ---- the key ------------------------------------------------------------------------------------

def _chip():
    import optiga
    return optiga.Chip(), optiga.DATA[9]


def _unload():
    """The chip's driver out of memory: the reader needs the room for the next transaction. Version 11 kept it
    loaded (14 KB) and the reader then had no room on a real wedgie: "add an owner" came up as the red "can't
    read this" (Austin, 12-06). Not slhdsasafe_slh: machine code is never given back."""
    for m in ("optiga", "trustm", "slhdsasafe_key"):
        sys.modules.pop(m, None)
    gc.collect()


def seeded():
    c, slot = _chip()
    m = c.metadata(slot)
    return m.get(0xE8) == b"\x21" and m.get(0xD1) == b"\xff"


def make_seed():
    c, slot = _chip()
    c.write(slot, c.random(64), erase=True)
    c.set_metadata(slot, {0xE8: b"\x21", 0xD1: b"\xff", 0xD3: b"\x00"})     # a secret to derive from; read: never


OPEN = b"\xe1\xfc\x07"     # a change rule: only while the object's lifecycle is below 07


def _sealed(m):
    """This metadata is a secret of this app's, locked for good: the lifecycle is 07 AND the change rule closes
    at 07 (the lifecycle alone protects nothing), read never, derive always, and no update rule that could
    reset it (D8). Review 12-02, P1-P3."""
    return (m.get(0xC0) == b"\x07" and m.get(0xD0) in (OPEN, b"\xff") and m.get(0xE8) == b"\x21"
            and m.get(0xD1) == b"\xff" and m.get(0xD3) == b"\x00" and 0xD8 not in m)


def is_locked():
    """The chip's own word. True, False."""
    c, slot = _chip()
    return _sealed(c.metadata(slot))


def lock_seed():
    """FOR GOOD. The seed can never be written, erased or made readable again, by anything: its change rule is
    "while the lifecycle is below 07", then the lifecycle goes to 07 and only ever goes up (audit 11-30, F4).
    The way Safe Signer locks its key (safe_key._lock; tried on a real Trust M, 10-15). Deriving stays open:
    that is how it signs, so that rule is checked (and set) before the lock, never after. Only a secret this
    app set up is locked."""
    c, slot = _chip()
    m = c.metadata(slot)
    if _sealed(m):
        return
    if m.get(0xC0) == b"\x07":          # fixed already, by something else, in a state that isn't ours: no repair
        raise OSError("the chip's slot is fixed in a state this app can't lock: make a new key on another wedgie")
    if m.get(0xE8) != b"\x21" or m.get(0xD1) != b"\xff":
        raise OSError("no secret of this app's in the chip")
    if 0xD8 in m:
        raise OSError("the chip's slot takes updates from outside: not locked")
    for tag, want, what in ((0xD3, b"\x00", "keep deriving open"), (0xD0, OPEN, "take the rule")):
        if m.get(tag) != want:
            c.set_metadata(slot, {tag: want})
            if c.metadata(slot).get(tag) != want:
                raise OSError("the chip didn't %s: not locked" % what)
    c.set_metadata(slot, {0xC0: b"\x07"})
    if not _sealed(c.metadata(slot)):
        raise OSError("the chip didn't lock")


def parts():
    """SK.seed, SK.prf, PK.seed (16 bytes each) and 16 spare. Two 32-byte derives: a size every Trust M does.
    A bytearray, so it can be zeroed: whoever asks for it calls done() when finished, whatever happens.
    One seed makes one key of one set (128f). Never derive a 128s key from these bytes."""
    c, slot = _chip()
    p = bytearray(64)
    p[0:32] = c.derive(slot, 32, LABEL_A, method="prf256")
    p[32:64] = c.derive(slot, 32, LABEL_B, method="prf256")
    return p


def done(p, st):
    """The secret is not needed any more: zeros over it, over the signer's state and the stack it used, and
    over all free memory. The chip's answers and the driver's copies were plain bytes: they can't be zeroed
    where they are, so every freed block is taken once (new memory comes zeroed) and let go."""
    if p:
        for i in range(len(p)):
            p[i] = 0
    if st:
        try:
            import slhdsasafe_slh as S
            S.wipe(st)
        except Exception as e:
            print("slhdsasafe: wipe:", e)
            for i in range(len(st)):
                st[i] = 0
    gc.collect()
    held = None                         # a chain, not a list: a list has to grow, and when it can't the loop
    for n in (2048, 256, 32, 16):       # stopped with memory still free (audit 12-10, A10)
        try:
            while True:
                held = (bytearray(n), held)
        except MemoryError:
            pass
    held = None
    gc.collect()


def public_key(p=None):
    """The public key the chip's secret makes, 64 hex. p: the secret, already asked for (the caller wipes it)."""
    import slhdsasafe_slh as S
    mine = p is None
    st = m = None
    try:
        if mine:
            p = parts()
        m = memoryview(p)
        st = bytearray(S.size())
        root = bytearray(16)
        S.root(st, 1, m[0:16], m[32:48], root)
        return binascii.hexlify(bytes(m[32:48]) + root).decode()
    finally:
        m = None
        done(p if mine else None, st)


def same_key():
    """The chip still gives the saved key's secret: the public key is worked out again."""
    return bool(key) and public_key() == key


def _sig_file():
    return "%s/%s/sig.bin" % (save.ROOT, save.game)


def _open_sig():
    """The file a signature is kept in while it is made and checked. Opened once, before the signing: an open
    takes 1.1 KB in one piece, and a heap in the middle of a signing did not always have it (wedgie-dev
    tools/pqreal.mjs, 12-09)."""
    try:
        return open(_sig_file(), "w+b")
    except OSError:
        save.store("sig", b"")          # the folder, and the file
        return open(_sig_file(), "w+b")


def _empty_sig():
    """Nothing of a signature stays on the wedgie: the file, empty."""
    try:
        with open(_sig_file(), "wb"):
            pass
    except OSError:
        pass


def _blocks(S):
    """The signer's state, the checker's state and one part (704 bytes: the biggest of either set): 1.7 KB in
    all, inside room when the heap gives it back (on_sign let it go for the reader), else a block of their own."""
    n = S.size()
    hold()
    b = room if room and len(room) >= 2 * n + 704 else bytearray(2 * n + 704)
    v = memoryview(b)
    return v[0:n], v[n:2 * n], v[2 * n:2 * n + 704]


def _sign_checked(S, p, kb, h, f, st, vst, part, bar, test=False):
    """One whole signature of the 32-byte hash h, written to f (17,088 bytes), then read back from f and checked
    the way a verifier checks it. Returns only when it checks. Nothing is sent from here.
    p: the secret (parts()). kb: the public key's 32 bytes. test: the new key's test message, not a Safe's.
    ValueError "not this key": the secret does not make kb's root. ValueError "fault": a step found a fault,
    or the finished signature did not check."""
    import loader
    m = memoryview(p)
    r = part[0:16]
    f.seek(0)
    if test:
        S.begin_hash(st, m[0:16], m[16:32], kb[0:16], kb[16:32], h, r, True)
    else:
        S.begin_hash(st, m[0:16], m[16:32], kb[0:16], kb[16:32], h, r)
    f.write(r)
    for i in range(FORS):
        f.write(part[:S.fors(st, i, part)])
    for i in range(LAYERS):
        if bar:
            bar.to((i + 1) / (LAYERS + 2))
        else:
            loader.what("part %d of %d" % (i + 2, LAYERS + 2))
        S.layer(st, part)               # the last one wipes the state: the secret is out of it
        f.write(part[:608])
    f.flush()
    m = None
    # read back, from the file: what would be sent
    f.seek(0)
    if f.readinto(r) != 16:
        raise ValueError("fault")
    if test:
        S.check_hash(vst, kb[0:16], kb[16:32], h, r, True)
    else:
        S.check_hash(vst, kb[0:16], kb[16:32], h, r)
    left = FORS + LAYERS
    for i in range(FORS + LAYERS):
        n = 112 if i < FORS else 608
        if f.readinto(part[:n]) != n:
            raise ValueError("fault")
        left = S.check(vst, part[:n])
    if left != 0 or f.read(1):
        raise ValueError("fault")
    if bar:
        bar.to(1)


def make_key():
    """The public key, 64 hex (PK.seed, PK.root), or None. The chip must give the same secret twice, and the new
    key signs a test message that checks, before anyone sees its address: a wrong root (a fault, a bad derive)
    would lock a Safe's money for good (review of PQ Safe Signer 14, 12-09). The test message is FIPS 205's pure
    form with the context "test": no contract takes it (they check the empty context)."""
    import slhdsasafe_slh as S
    p = q = f = st = vst = part = None
    bar = ui.progress("Making the key", "about a minute")
    try:
        p = parts()
        q = parts()
        if p != q:
            return None
        k = public_key(p)
        if public_key(q) != k:
            return None
        st, vst, part = _blocks(S)
        f = _open_sig()
        try:
            _sign_checked(S, p, binascii.unhexlify(k), bytes(32), f, st, vst, part, bar, True)
        except ValueError as e:
            print("slhdsasafe: key test:", e)
            return None
        return k
    finally:                            # the secret first, the file after (audit 12-10, A11)
        bar = None
        if st:
            S.wipe(st)
        st = vst = part = None
        done(p, None)
        done(q, None)
        if f:
            f.close()
        f = None
        _empty_sig()
        _keep()


def find_curve(make=False):
    """The chip's P-256 key: Safe Signer's own (KEY2, its public half kept in the chip, both locked for good:
    slhdsasafe_key.py is Safe Signer's code). The chip is asked at every start. make: the chip has none, so one is
    made and locked. A chip whose key is locked by something else has none for us: the post-quantum key alone then.
    Only "Make the key" comes here: its public half is saved, and a start reads the save (find_key), never the
    chip. Loading the chip's driver at every start left the heap in pieces: no room for the signing bar after a
    long transaction (tools/pqchip.mjs, 12-05). A saved key that isn't the chip's signs nothing a Safe takes:
    wedgie.dev checks the signature against it."""
    global curve, owner
    was = curve
    curve = None
    try:
        import slhdsasafe_key
        state, k = slhdsasafe_key.start(None)
        if state == "none" and make:
            k = slhdsasafe_key.make()
            state = "ok"
        if state == "ok":
            curve = {"x": k["x"], "y": k["y"]}
        save.store("curve", curve)
        return state
    finally:
        if curve != was:
            owner = signer = None       # another owner contract: worked out again
        _unload()


def _curve_sign(dg):
    import optiga
    return optiga.Chip().sign(optiga.KEY2, dg)


def webauthn_digest(h):
    """What the chip's P-256 key signs: the WebAuthn message Safe's signer contract rebuilds, the Safe tx hash
    as its challenge (Safe Signer's safe.py, the same bytes)."""
    import hashlib
    auth = hashlib.sha256(RP_ID).digest() + b"\x05\x00\x00\x00\x00"     # user present + verified
    ch = binascii.b2a_base64(h).decode().strip().rstrip("=").replace("+", "-").replace("/", "_")
    cdj = '{"type":"webauthn.get","challenge":"' + ch + '",' + FIELDS + "}"
    return auth, hashlib.sha256(auth + hashlib.sha256(cdj.encode()).digest()).digest()


def find_key():
    """The saved public key. A secret already in the chip with no key saved is never taken up here: only
    "Make the key" does that, after its question says the secret was there already (audit 11-30, F7)."""
    global key, locked, owner, curve, signer
    key = save.load("pk", None)
    owner = signer = None
    locked = bool(key) and bool(save.load("locked", False))    # for the screen and the page; pq_lock asks the chip
    curve = save.load("curve", None) if key else None


# ---- the screen: black ---------------------------------------------------------------------------

def head():
    d.fill(INK)
    ui.band(d)
    d.center_text("SLH-DSA SAFE SIGNER", 46, GREEN)


def find_owner():
    """Its owner contract's address, worked out once per key (keccak in plain Python, a few seconds) and saved.
    It can't be worked out (no memory): None, and the home screen shows the key instead."""
    global owner, signer
    signer = owner or None
    if not key:
        owner = signer = None
        return
    if owner is not None:
        return
    s = save.load("owner", None)
    cx = curve["x"] if curve else None
    cy = curve["y"] if curve else None
    # a save that is not this key's, this chip key's (both halves) or this code's is worked out again (A13)
    if (isinstance(s, dict) and s.get("v") == 1 and s.get("pk") == key and s.get("x") == cx and s.get("y") == cy
            and isinstance(s.get("address"), str) and len(s["address"]) == 42):
        owner = signer = s["address"]
        return
    owner = ""                          # tried: not again on every draw
    ui.progress("Finding your address", "Safe owner", False)
    try:
        gc.collect()
        import slhdsasafe_addr
        owner = slhdsasafe_addr.both(key, curve["x"], curve["y"]) if curve else slhdsasafe_addr.address(key)
        signer = owner or None
        save.store("owner", {"v": 1, "pk": key, "x": cx, "y": cy, "address": owner})
    except Exception as e:
        sys.print_exception(e)
    finally:
        sys.modules.pop("slhdsasafe_addr", None)
        gc.collect()


def draw_home():
    """The title, its owner contract's address (the same on every chain) as a big blockie and big text: what
    wedgie.dev/slhdsasafe shows as this wedgie, to compare."""
    find_owner()
    head()
    if key and owner:
        import slhdsasafe_blockie
        slhdsasafe_blockie.draw(d, owner, 88, 60, 8, GREY)
        for i in range(3):
            d.center_text(owner[i * 14:i * 14 + 14], 130 + i * 20, WHITE, 2)
    elif key:
        d.center_text("key", 84, GREY)
        d.center_text(key[:16], 100, WHITE)
        d.center_text(key[16:32], 114, WHITE)
        d.center_text("wedgie.dev/slhdsasafe", 150, GREY)
    else:                               # the key is started here, on the wedgie: green asks, green makes it
        d.center_text("No key yet", 92, WHITE, 2)
        d.center_text("Press green", 128, GREEN, 2)
        d.center_text("wedgie.dev/slhdsasafe", 166, GREY)
    if key and not locked:
        d.center_text("key not locked", 194, RED)
    elif key and owner:
        d.center_text("needs both keys" if curve else "one key: add the chip key", 194, GREY)
    if note:
        d.center_text(note[:28], 208, RED if note.startswith("!") else GREEN)
    d.center_text("test: small money only", 222, GREY)
    d.show()


def ask(q, lines, yes, hold=0, look=0):
    """A yes/no question. Only real presses count. q: the big words (a string, or lines of at most 15).
    lines: small text, or (text, color). hold: ms green must stay down for a yes (a white line grows on it).
    look 0: black. 1: black, the big words red. 2: a red screen, "! WARNING !".
    Nothing is ever drawn under the buttons: too much to show is an error, not a question."""
    k = L.Keys(physical=True)
    k.pressed()
    if look == 2:
        d.fill(RED)
        d.center_text("! WARNING !", 14, WHITE, 2)
        y = 42
    else:
        d.fill(INK)
        ui.band(d)
        d.center_text("SLH-DSA SAFE SIGNER", 40, GREEN)
        y = 56
    big = ui.wrap(q, 15) if isinstance(q, str) else q
    if y + 24 * len(big) + (6 if big else 0) + 13 * len(lines) > 187 or max([len(s) for s in big] + [0]) > 15:
        raise ValueError("too much to show")
    for s in big:
        d.center_text(s, y, RED if look == 1 else WHITE, 2)
        y += 24
    if big:
        y += 6
    for s in lines:
        c = WHITE if look else GREY
        if isinstance(s, tuple):
            s, c = s
        if len(s) > 28:
            raise ValueError("too much to show")
        d.center_text(s, y, c)
        y += 13
    return _answer(k, yes, hold, look == 2)


def _answer(k, yes, hold=0, red=False):
    """The two bars, then the answer. hold: ms green must stay down for a yes (a white line grows on it)."""
    ui.buttons(d, yes, "no")
    if red:                             # the no bar is red on red: a white line keeps it a button
        d.fill_rect(0, 212, 240, 2, WHITE)
    d.show()
    ui.drawn = time.ticks_ms()
    if not hold:
        return ui.wait(k, ASK_MS)

    def fill(e):
        if e:
            d.fill_rect(0, 184, e * 240 // hold, 4, WHITE)
        else:
            d.fill_rect(0, 184, 240, 4, GREEN)
        d.show_rect(0, 184, 240, 4)
    return ui.wait(k, ASK_MS, hold=hold, fill=fill)


# ---- a Safe transaction: its pieces -----------------------------------------------------------------
# All of this is Safe Signer's (safe.py), with its lessons: bytes not hex, one block for the bundle taken at
# start while the heap is whole, and given back only when memory runs out.

pieces = []             # a big tx's data, sent ahead in pq_data lines (bytes, one per piece)
have = 0
room = None             # the block the joined data lands in
clear = []              # the clear-signing bundle: pieces, or a view of clear_buf
clear_buf = None
clear_have = 0


def hold():
    global room
    if room is None:
        gc.collect()
        try:
            room = bytearray(9216)      # more than MAX_DATA + 64, and more than the progress bar's one block
                                        # (8,980 bytes): given back before signing, the bar then has a hole to fit
        except MemoryError:
            pass


def _piece(m):
    """A piece's bytes: {"raw": k} and k bytes after the line, else its "hex". None for a bad one."""
    k = m.get("raw")
    if k is None:
        try:
            return binascii.unhexlify(str(m.get("hex") or ""))
        except Exception:
            return None
    if not isinstance(k, int) or not 0 < k <= RAW:
        return None
    b = bytearray(k)
    W.lines().raw(memoryview(b), _poll)
    return b


def on_data(mid, m):
    global pieces, have
    at = m.get("at")
    b = _piece(m)
    if at == 0:
        pieces, have = [], 0
        hold()
    if b is not None and have + len(b) > MAX_DATA:
        pieces, have = [], 0
        W.send({"id": mid, "type": "error", "error": "too big: a wedgie takes up to %d bytes of tx data" % MAX_DATA})
        return
    if b is None or at != have or len(b) > (CHUNK // 2 if m.get("raw") is None else RAW):
        pieces, have = [], 0
        W.send({"id": mid, "type": "error", "error": "bad piece"})
        return
    m = None
    pieces.append(b)
    have += len(b)
    W.send({"id": mid, "type": "pq_data", "have": have})


def _lend():
    """On a MemoryError: a block kept for later back to the heap. room first, clear_buf the next time."""
    global clear_buf, room
    if room is not None and not have:
        room = None
    elif clear_buf and not clear_have and not isinstance(clear, memoryview):
        clear_buf = None
    gc.collect()


def _keep():
    """room and clear_buf again once nothing big is in flight."""
    global clear_buf
    if have or clear_have:
        return
    hold()
    if clear_buf is None:
        gc.collect()
        try:
            clear_buf = bytearray(CLEAR_BUF)
        except MemoryError:
            pass


def _join(parts):
    gc.collect()
    try:
        return b"".join(parts)
    except MemoryError:
        _lend()
        return b"".join(parts)


def review_round():
    v = save.load("review", None)
    return v["round"] if v else 0


def clear_tag():
    try:
        import slhdsasafe_roots
        return slhdsasafe_roots.TAG
    except ImportError:
        return None


def on_clear(mid, m):
    global clear, clear_have
    at = m.get("at")
    if at == 0:
        clear, clear_have = [], 0
        n = m.get("n")
        if isinstance(n, int) and 0 < n <= CLEAR_MAX:
            if clear_buf and n <= len(clear_buf):
                clear = memoryview(clear_buf)[:n]
            else:
                gc.collect()
                try:
                    clear = memoryview(bytearray(n))
                except MemoryError:
                    pass
    k, mv = m.get("raw"), isinstance(clear, memoryview)
    if mv and at == clear_have and isinstance(k, int) and 0 < k <= RAW and clear_have + k <= len(clear):
        W.lines().raw(clear[clear_have:clear_have + k], _poll)
        clear_have += k
        W.send({"id": mid, "type": "pq_clear", "have": clear_have})
        return
    b = _piece(m)
    if b is None or at != clear_have or len(b) > (CHUNK // 2 if k is None else RAW) or clear_have + len(b) > (len(clear) if mv else CLEAR_MAX):
        clear, clear_have = [], 0
        W.send({"id": mid, "type": "error", "error": "bad clear piece (a bundle is up to %d bytes)" % CLEAR_MAX})
        return
    m = None
    if isinstance(clear, memoryview):
        clear[clear_have:clear_have + len(b)] = b
    else:
        clear.append(b)
    clear_have += len(b)
    W.send({"id": mid, "type": "pq_clear", "have": clear_have})


# ---- its fields ---------------------------------------------------------------------------------------

def _num(v, what):
    """A whole number: an int, or a string of digits. No floats, no true/false."""
    if type(v) is str and v.isdigit() and len(v) <= 78:
        v = int(v)
    if type(v) is not int or v < 0 or v >= 1 << 256:
        raise ValueError("bad " + what)
    return v


def _adr(v, what):
    if not isinstance(v, str) or len(v) != 42 or v[:2] != "0x":
        raise ValueError("bad " + what)
    return hx(binascii.unhexlify(v[2:]))


def parse(t):
    """The fields, checked, the way the reader takes them. data "@": the pieces sent ahead. A bundle sent ahead
    comes along as tx["clear"]. Both are used up, whatever happens."""
    global pieces, have, room, clear, clear_have
    if t.get("data") == "@":
        room = None
    parts, n, clear, clear_have = clear, clear_have, [], 0
    try:
        cb = (parts if n == len(parts) else None) if isinstance(parts, memoryview) else _join(parts) if parts else None
    except MemoryError:                 # no block for it: the pages without it, never an error
        cb = None
    parts, pieces, have = pieces, [], 0
    data = t.get("data") or "0x"
    if data == "@":
        data = _join(parts)
        parts = None
        gc.collect()
    else:
        parts = None
        if not isinstance(data, str) or data[:2] != "0x" or len(data) > 2 + 2 * LINE_DATA:
            raise ValueError("bad data")
        data = binascii.unhexlify(data[2:])
    z = "0x" + "0" * 40
    tx = {"chainId": _num(t["chainId"], "chainId"), "safe": _adr(t["safe"], "safe"), "to": _adr(t["to"], "to"),
          "value": _num(t.get("value", 0), "value"), "data": data, "operation": _num(t.get("operation", 0), "operation"),
          "safeTxGas": _num(t.get("safeTxGas", 0), "safeTxGas"), "baseGas": _num(t.get("baseGas", 0), "baseGas"),
          "gasPrice": _num(t.get("gasPrice", 0), "gasPrice"), "gasToken": _adr(t.get("gasToken") or z, "gasToken"),
          "refundReceiver": _adr(t.get("refundReceiver") or z, "refundReceiver"), "nonce": _num(t["nonce"], "nonce")}
    if tx["operation"] > 1:
        raise ValueError("bad operation")
    tx["clear"] = cb
    tx["sim"] = None
    tx["both"] = t.get("both") is True
    return tx


def safe_tx_hash(tx):
    """EIP-712, as Safe 1.3+ computes getTransactionHash."""
    from slhdsasafe_keccak import keccak256 as k
    dom = k(DOMAIN + word(tx["chainId"]) + aword(tx["safe"]))
    st = k(b"".join((SAFE_TX, aword(tx["to"]), word(tx["value"]), k(tx["data"]), word(tx["operation"]),
                     word(tx["safeTxGas"]), word(tx["baseGas"]), word(tx["gasPrice"]), aword(tx["gasToken"]),
                     aword(tx["refundReceiver"]), word(tx["nonce"]))))
    return k(b"\x19\x01" + dom + st)


def eth(wei):
    s = "%019d" % wei
    w, f = s[:-18], s[-18:].rstrip("0")
    return w + ("." + f if f else "")          # all of it: nothing rounded away


def _rows(s):
    return [s[i:i + 28] for i in range(0, len(s), 28)]


# ---- its pages: Safe Signer's, on black ---------------------------------------------------------------

def _h(line, big=False):
    k = line[2] if len(line) > 2 else None
    return (30 if len(line[0]) <= 10 else 22) if k == BIG else (52 if big else 38) if k == ADDR else 6 if k == "gap" else 12


def _on_black(c):
    return WHITE if c == INK else GREY if c == MUTED else GREEN if c == GREEN_D else c


def _iconed(s, c, i, y):
    sc = 3 if len(s) <= 10 else 2 if len(s) <= ui.COLS_BIG else 1
    for n in (24, 16) if sc == 3 else (16,):
        w = 8 * len(s) * sc + n + 4
        if w <= d.width - 4:
            import slhdsasafe_icons
            x, ty = (d.width - w) // 2, y + 5 - sc
            slhdsasafe_icons.draw(d, i, x, ty + (8 * sc - n) // 2, n)
            if sc == 1:
                d.text(s, x + n + 4, ty, c)
            else:
                d.big_text(s, x + n + 4, ty, c, sc)
            return True
    return False


def _draw(lines, y, bottom=182, big=False):
    import slhdsasafe_blockie
    for l in lines:
        if y + _h(l, big) > bottom:
            break
        s, c, k = l[0], _on_black(l[1]), (l[2] if len(l) > 2 else None)
        if k == BIG and len(l) > 3 and l[3] is not None and _iconed(s, c, l[3], y):
            pass
        elif k == BIG and len(s) <= 10:
            d.center_text(s, y + 3, c, 3)
        elif k == BIG and len(s) <= ui.COLS_BIG:
            d.center_text(s, y + 2, c, 2)
        elif k == ADDR and big:
            slhdsasafe_blockie.draw(d, s, 30, y + 2, 6, GREY)
            for i in range(3):
                d.text(s[i * 14:i * 14 + 14], 94, y + 4 + i * 15, c)
        elif k == ADDR:
            slhdsasafe_blockie.draw(d, s, 12, y + 2, 4, GREY)
            d.text(s[:22], 54, y + 6, c)
            d.text(s[22:], 54, y + 20, c)
        elif s:
            d.center_text(s, y + (4 if k == BIG else 0), c)
        y += _h(l, big)
    return y


def _checksum(a):
    from slhdsasafe_keccak import keccak256
    h = a[2:].lower()
    kh = binascii.hexlify(keccak256(h.encode())).decode()
    return "0x" + "".join(c.upper() if int(kh[i], 16) >= 8 else c for i, c in enumerate(h))


def _card(safe):
    """Which Safe: its blockie and its whole address, the first 6 and last 4 in white. A green line under it."""
    import slhdsasafe_blockie
    slhdsasafe_blockie.draw(d, safe, 9, 5, 5, GREY)
    a = _checksum(safe)
    for i in range(3):
        s = a[i * 14:i * 14 + 14]
        for j, ch in enumerate(s):
            n = i * 14 + j
            d.text(ch, 60 + 8 * j, 7 + i * 13, WHITE if n < 6 or n >= 38 else GREY)
    d.fill_rect(0, 48, 240, 2, GREEN)


def _fit(lines):
    """The lines in parts that each fit a page."""
    parts, part, h = [], [], 0
    for l in lines:
        if part and h + _h(l) > ROOM:
            parts.append(part)
            part, h = [], 0
        part.append(l)
        h += _h(l)
    return parts + [part] if part or not parts else parts


def _page(head, lines, yes, k, foot, safe, hold=0):
    """One page of the question. True on a real green (held, if hold), False on red or no answer."""
    if sum(_h(l) for l in lines) > ROOM or any(len(l[0]) > (42 if len(l) > 2 and l[2] == ADDR else 28) for l in lines):
        raise ValueError("too much to show")
    k.pressed()                         # a press from the page before is not this page's
    d.fill(INK)
    _card(safe)
    ui.title(d, head, 54, 1, RED if any(l[1] == RED and len(l) > 2 for l in lines) else WHITE)
    _draw(lines, 76, 170, sum(_h(l, True) for l in lines) <= ROOM)
    d.center_text(foot[:ui.COLS_SMALL], 172, WHITE)   # the chain and the nonce: the same Safe is on each chain
    return _answer(k, yes, hold)


def _send(tx):
    """A plain send, the whole amount: nothing rounded away."""
    a = "%s %s" % (eth(tx["value"]), coin(tx))
    big = [(a, INK, BIG)] if len(a) <= ui.COLS_BIG else [(r, INK) for r in _rows(a)]
    return "Send", big + ([("to this Safe", GREEN_D)] if tx["to"] == tx["safe"] else [("to", MUTED), (tx["to"], INK, ADDR)])


def _plain(tx):
    """What this app can say with no reader loaded (no memory for it, or a batch it can't take apart)."""
    t, lines = _bare(tx)
    return t, lines + ([("no memory to read it", MUTED)] if tx.get("plain") else [])


def _bare(tx):
    if tx["operation"]:
        return "Danger", [("can take all", RED, BIG), ("runs this code as the Safe", RED), (tx["to"], RED, ADDR)]
    if tx["to"] == tx["safe"]:          # owners, modules, the guard: it changes who controls the Safe
        return "Danger", [("can take all", RED, BIG), ("changes this Safe:", RED), ("can't read how", RED)]
    out = [(r, RED) for r in _rows("+ %s %s" % (eth(tx["value"]), coin(tx)))] if tx["value"] else []
    return "Unknown", out + [("can't read this", RED, BIG), ("on", MUTED), (tx["to"], RED, ADDR)]


def _unclear():
    for m in ("slhdsasafe_8362", "slhdsasafe_7730", "slhdsasafe_wire", "slhdsasafe_book"):     # loaded only while reading one
        sys.modules.pop(m, None)
    gc.collect()


def read(tx):
    """[(title, lines)]: what the transaction does, a page per action in a batch. Safe Signer's confirm, but it
    never refuses: a delegatecall is its red "Danger" page, a batch it can't take apart too."""
    if tx.get("plain"):
        return [_plain(tx) if tx["data"] or tx["operation"] else _send(tx)]
    if not tx["data"] and not tx["operation"]:
        return [_send(tx)]
    pages = None
    if tx.get("clear"):                 # descriptors came along: read before slhdsasafe_read takes the heap
        try:
            import slhdsasafe_7730
            if tx["operation"]:
                tx["pre"] = slhdsasafe_7730.reads(tx)
            else:
                c = slhdsasafe_7730.read(tx, tx["clear"])
                if isinstance(c, tuple):
                    pages = [c]
                else:
                    tx["why"] = c
            tx["clear"] = None
        except MemoryError:             # the bundle stays for the next try (on_sign)
            raise
        except Exception as e:          # a bundle that breaks the reader: its own red page, never an error
            print("slhdsasafe: bundle:", e)
            pages = tx["clear"] = None
            tx.pop("pre", None)
        finally:
            _unclear()
    if pages is None:
        try:
            import slhdsasafe_read
        except MemoryError:
            sys.modules.pop("slhdsasafe_read", None)
            _lend()
            import slhdsasafe_read
        acts = None
        try:
            acts = slhdsasafe_read.batch(tx)
            pages = [slhdsasafe_read.describe(tx)] if acts is None else slhdsasafe_read.fold(acts)
        except ValueError:              # a bad batch
            pages = None
        finally:
            del acts
            sys.modules.pop("slhdsasafe_read", None)
            _unclear()
    return pages or [_plain(tx)]


ADD_OWNER = b"\x0d\x58\x2f\x13"       # addOwnerWithThreshold(address owner, uint256)
SWAP_OWNER = b"\xe3\x18\xb5\x2b"      # swapOwner(address prev, address old, address new)
MULTISEND = b"\x8d\x80\xff\x0a"       # multiSend(bytes)


SELF_RED = {b"\x61\x0b\x59\x25": "module", b"\xe1\x9a\x9d\xd9": "guard", b"\xf0\x8a\x03\x23": "handler",
            b"\xe0\x68\xdf\x37": "guard"}     # enableModule, setGuard, setFallbackHandler, setModuleGuard (address)
REMOVE_OWNER = b"\xf8\xdc\x5d\xd9"    # removeOwner(address prev, address owner, uint256)
THRESHOLD = b"\x69\x4e\x80\xc3"       # changeThreshold(uint256)


def _control(safe, to, data, deep=0):
    """Every way a call changes who controls this Safe, as (kind, address): the Safe calling itself, alone or
    inside a batch (MultiSend's packed calls: operation, to, value, length, data). Kinds: owner (a new one),
    gone (an owner removed), module / guard / handler (turned on), count (owners needed), rules (a call to its
    spending rules or the factory that makes them), recovery (a call to a recovery module)."""
    out, sel = [], bytes(data[:4])
    if to == safe or (deep and to == "0x" + "0" * 40):     # in a batch MultiSend 1.5.0 reads to = 0 as the Safe
        if sel == ADD_OWNER and len(data) >= 36:
            out.append(("owner", hx(data[16:36])))
        elif sel == SWAP_OWNER and len(data) >= 100:
            out.append(("owner", hx(data[80:100])))
        elif sel == REMOVE_OWNER and len(data) >= 68:
            out.append(("gone", hx(data[48:68])))
        elif sel in SELF_RED and len(data) >= 36:
            out.append((SELF_RED[sel], hx(data[16:36])))
        elif sel == THRESHOLD:
            out.append(("count", ""))
    elif len(data) >= 4:
        import slhdsasafe_book as B
        if to in B.RECOVERY:
            out.append(("recovery", to))
        elif to == B.MODULE_FACTORY or (hx(sel)[2:] in ROLES_SELS and to == B.roles_of(safe)):
            out.append(("rules", to))
    if sel == MULTISEND and len(data) >= 68 and deep < 2:
        n = int.from_bytes(data[36:68], "big")
        b = memoryview(data)[68:68 + n]
        at = 0
        while at + 85 <= len(b):
            ln = int.from_bytes(b[at + 53:at + 85], "big")
            if at + 85 + ln > len(b):
                break
            out += _control(safe, hx(b[at + 1:at + 21]), bytes(b[at + 85:at + 85 + ln]), deep + 1)
            at += 85 + ln
    return out


# the Safe's spending rules (Zodiac Roles): the selectors the reader knows (slhdsasafe_read.ROLES_SELS)
ROLES_SELS = ("957ed2b3", "610b5925", "e009cfde", "0c6c76b8", "0172a43a", "7508dd98", "a8ec43ee", "2916a9af")
CONTROL = {"module": ["Turns on a module:", "It can take everything."],
           "guard": ["Sets a guard:", "It can lock this Safe."],
           "handler": ["Sets a fallback handler:", "It can take everything."],
           "rules": ["Changes who may spend", "with no wedgie, through:", "It can take everything."],
           "recovery": ["Changes who can recover", "this Safe, through:", "They can take everything."]}


def risks(tx):
    """What no page of the reader says: (level, groups of lines). A gas refund can take everything (2).
    A new owner that is not this wedgie's takes the Safe (2: audit 12-10, A1); so does a module, a guard, a
    fallback handler, spending rules, a recovery change, or this wedgie's owner removed (2: this app's audit, S1, S2, S4). The SLH-DSA key signing alone
    when this wedgie has a chip key (1: A3). safeTxGas not 0 (1: A6). A chain this app has no name for (1)."""
    lv, g, z = 0, [], "0x" + "0" * 40
    mine = (owner or "").lower()
    seen = []
    for kind, a in _control(tx["safe"], tx["to"], tx["data"] or b""):
        if (kind, a) in seen:
            continue
        seen.append((kind, a))
        if kind == "owner":
            if a != mine:               # whoever holds that address owns the Safe after this
                lv = 2
                g.append(["A new owner that is", "NOT this wedgie:"] + _rows(_checksum(a)) + ["It can take everything."])
        elif kind == "gone":
            if a == mine:               # any owner left then holds the Safe alone (audit 12-10 of this app, S4)
                lv = 2
                g.append(["Removes THIS wedgie as an", "owner. The owners left", "keep everything."])
        elif kind == "count":
            lv = lv or 1
            g.append(["Changes how many owners", "must sign."])
        else:                           # a module, a guard, a handler, spending rules, recovery (S1, S2): red
            lv = 2                      # whatever name the reader has for the address
            t = CONTROL[kind]
            g.append(t[:-1] + _rows(_checksum(a)) + t[-1:])
    if curve and not tx.get("both"):
        lv = lv or 1
        g.append(["Signed by the SLH-DSA key", "alone, not the chip key."])
    if tx["safeTxGas"]:
        lv = lv or 1
        g.append(["safeTxGas is not 0: whoever", "sends this can make it fail."])
    if tx["gasPrice"]:                  # the Safe pays (gas used + baseGas) x price to refundReceiver
        lv = 2
        t = ["Pays a gas refund: up to"]
        if tx["gasToken"] != z:
            t += ["all of its token"] + _rows(tx["gasToken"]) + ["to"]
        else:
            t.append("all its %s, to" % coin(tx))
        g.append(t + (_rows(tx["refundReceiver"]) if tx["refundReceiver"] != z else ["whoever runs it."]))
    if tx["chainId"] not in CHAINS:
        lv = lv or 1
        g.append(["A chain this app doesn't", "know:"] + _rows(str(tx["chainId"])))
    return lv, g


def pages(groups, n):
    """Groups of lines onto pages of at most n lines, a blank line between groups. No group is split."""
    out = [[]]
    for g in groups:
        if out[-1] and len(out[-1]) + 1 + len(g) > n:
            out.append([])
        if out[-1]:
            out[-1].append("")
        out[-1] += g
    return out


def confirm(tx):
    """Every page, in order: green goes on, red says no. The last one signs: a press if nothing is red, green
    held 3 seconds for a small red line or an unknown chain, 6 for a red page or a gas refund."""
    k = L.Keys(physical=True)
    pp = [(h, part) for h, lines in read(tx) for part in _fit(lines)]
    gc.collect()
    lv = 0
    for h, lines in pp:
        for l in lines:
            if l[1] == RED:
                lv = max(lv, 2 if len(l) > 2 else 1)
    rlv, g = risks(tx)
    warn = pages(g, 9 if rlv == 2 else 5) if g else []      # two lines less: the chain and the nonce go under
    lv = max(lv, rlv)
    n, ms = len(pp) + len(warn), (0, 3000, 6000)[lv]
    cn = CHAINS.get(tx["chainId"], "unknown chain")     # its number is on the warning page, whole

    def foot(i):
        p = "%d/%d " % (i + 1, n) if n > 1 else ""
        for f in ("%s%s, nonce %d", "%s%s #%d"):
            f = f % (p, cn, tx["nonce"])
            if len(f) <= ui.COLS_SMALL:
                return f
        raise ValueError("too much to show")    # never a chain or a nonce cut short

    def yes(i):
        return "next" if i < n - 1 else "hold %d seconds" % (ms // 1000) if ms else "sign"
    for i, (h, lines) in enumerate(pp):
        if not _page(h, lines, yes(i), k, foot(i), tx["safe"], ms if i == n - 1 else 0):
            return False
    for j, p in enumerate(warn):
        i = len(pp) + j
        if not ask([] if rlv == 2 else ["Careful"], p + ["", (foot(i), WHITE)], yes(i), ms if i == n - 1 else 0, rlv):
            return False
    return True


def on_sign(mid, t):
    global note, room, clear_buf
    if not key:
        W.send({"id": mid, "type": "error", "error": "no key yet"})
        return
    two = t.get("both") is True         # the Safe's owner needs both keys: the page says so, it read the chain
    if two and not (curve and owner):
        W.send({"id": mid, "type": "error", "error": "this wedgie has no second key yet: add the chip key first"})
        return
    try:
        tx = parse(t)
    except Exception as e:
        W.send({"id": mid, "type": "error", "error": "bad tx: %s" % e})
        return
    chain = tx["chainId"]
    # room goes back to the heap while the transaction is read: the reader, with a bundle, left 12 KB free and
    # no piece of 1.1 KB for a file's buffer (wedgie-dev tools/pqreal.mjs --slh, 12-10). The data it was kept
    # for is joined by now, and this signer needs 1.7 KB, not PQ Safe Signer's 6.3: _blocks takes it again, or
    # a small block if the heap has no 9 KB.
    room = None
    gc.collect()
    try:
        for left in (3, 2, 1, 0):       # out of memory: what's kept back to the heap, twice; then the page this
            try:                        # app makes with no reader. Never an error for want of memory
                ui.progress("Reading the transaction", "", False)
                h = safe_tx_hash(tx)
                gc.collect()
                ok = confirm(tx)
                break
            except MemoryError as e:
                print("slhdsasafe: no memory, tries left:", left, e)
                if not left:
                    raise
                if left < 3:            # the first time the bundle stays: only a kept block goes back
                    tx["clear"] = None
                _unclear()
                _unload()
                _lend()
                if left == 1:
                    tx["plain"] = True
    except ValueError as e:             # it didn't fit on the screen: never sign what wasn't shown
        W.send({"id": mid, "type": "error", "error": str(e)})
        return
    finally:
        tx["data"] = tx["clear"] = None
    hx_ = hx(h)
    if not ok:
        note = "! not signed"
        _keep()
        W.send({"id": mid, "type": "refused", "safeTxHash": hx_})
        return
    tx = None
    gc.collect()
    cv = None
    if two:                             # the chip's own key first: it signs the Safe tx hash, as Safe Signer does.
        # Its driver (14 KB) loads here and goes again. room is still held: it is the bar's block, and what the
        # chip step leaves behind (its answer) must not land in it. Kept loaded from the start (version 11) the
        # reader had 14 KB less.
        ui.progress("Signing", "starting", False)
        try:
            auth, dg = webauthn_digest(h)
            cr, cs = _curve_sign(dg)
            cv = {"r": "0x%064x" % cr, "s": "0x%064x" % cs, "authenticatorData": hx(auth), "clientDataFields": FIELDS}
            from slhdsasafe_keccak import keccak256
            # the post-quantum key signs the hash tied to the chain and the owner contract (BothSigner.slhHash)
            h = keccak256(BOTH_DOMAIN + word(chain) + aword(owner) + h)
        except BaseException:
            _unload()
            _keep()
            raise
        auth = dg = keccak256 = cr = cs = None
        _unload()
    # The signer's state, the checker's and one part live in room, the 9 KB block kept from the start: a real
    # heap has no other block after a transaction is read. clear_buf goes back: its 6.6 KB is where the bar's
    # 3 KB lands (firmware 0.3.92).
    import slhdsasafe_slh as S
    import loader
    clear_buf = None
    gc.collect()
    p = st = vst = part = f = None
    bar = ui.progress("Signing")
    try:
        st, vst, part = _blocks(S)
        f = _open_sig()                 # once, now: see _open_sig
        kb = binascii.unhexlify(key)
        p = parts()
        if bytes(memoryview(p)[32:48]) != kb[0:16]:
            raise ValueError("not this key")
        _sign_checked(S, p, kb, h, f, st, vst, part, bar)      # "not this key": the signer worked the root out
        done(p, None)                   # the secret, gone before a byte is sent
        p = None
        bar = None                      # the bar's 3 KB back: a line of the signature takes 0.5 KB three times
        gc.collect()
        f.seek(0)
        line = part[0:256]
        sent = 0
        while sent < SIG:               # checked: now it may leave, from the file that was checked
            n = f.readinto(line)
            if not n:
                break
            print('@sig "%s"' % binascii.hexlify(line[:n]).decode())
            sent += n
        if sent != SIG:                 # the page counts the bytes too and sends nothing short
            raise OSError("the signature's file came back short")
    except ValueError as e:
        print("slhdsasafe: sign:", e)
        if str(e) == "fault":           # a glitch, a bad bit: a step's own check, or the check of the whole
            note = "! fault: not signed"    # signature. No byte of it was sent
            W.send({"id": mid, "type": "error", "error": "the wedgie found a fault while signing and stopped: nothing was signed. Try again."})
            return
        if str(e) == "not this key":
            note = "! the chip's key changed"
            W.send({"id": mid, "type": "error", "error": "the chip's key is not the saved one: its seed was rewritten"})
            return
        raise
    finally:                            # signed, refused by the chip, or broke: the secret is wiped
        try:                            # a flash that fails here must not skip the wipes below (audit, F4)
            if f:
                f.close()
            f = line = bar = None
            _empty_sig()
        except OSError as e:
            print("slhdsasafe: sig.bin:", e)
            f = line = bar = None
        if part:                        # a part that never left (a fault, a break): not kept
            for i in range(len(part)):
                part[i] = 0
        if vst:
            for i in range(len(vst)):
                vst[i] = 0
        _unload()                       # the driver first: what it held is then free memory, and done() takes it all
        done(p, st)
        S = p = st = vst = part = None
        _keep()
    note = "signed"
    m = {"id": mid, "type": "pq_sig", "safeTxHash": hx_, "pk": key, "bytes": SIG}
    if cv:
        m["curve"] = cv
        m["slhHash"] = hx(h)
    W.send(m)


def on_make(mid):
    """mid None: started on the wedgie (green on "No key yet"), the same questions; the answer goes out with no id."""
    global key, note
    if not key:
        have = seeded()
        # ours: this app put the secret there (a "Make the key" that was cut short)
        ours = have and save.load("mine", False)
        if not ask("Make a new key?", ["It takes a minute.", "Keep the wedgie plugged in."] + (["", "From this wedgie's own", "secret, locked in the chip."] if ours else ["", "It writes a new secret", "into the secure chip and", "locks it there for good."] if not have else ["", "From a secret that is", "already in the secure chip", "(PQ Safe Signer's is this).", "Not put there by you? It", "may be known. Press no."]), "make it"):
            W.send({"id": mid, "type": "refused"})
            return
        ui.progress("Making the key", "", False)
        if not have:
            make_seed()
            save.store("mine", True)
        lock_seed()                     # before the long part: nothing can ever replace or erase it
        k = make_key()
        if not k:
            note = "! no key: the chip"
            W.send({"id": mid, "type": "error", "error": "the chip gave two different keys, or the new key's test signature did not check: no key was made. Try again."})
            return
        save.store("pk", k)             # only now: a saved key has signed once, and it checked
        key = k
        _locked(True)
        note = "key made, locked"
        if not same_key():
            note = "! locked, key changed"
            W.send({"id": mid, "type": "error", "error": "locked, but the chip now gives another key: don't use this key"})
            return
    err = None
    if not curve:                       # the second key: the chip's own P-256 key, Safe Signer's if it has one
        try:
            state = find_curve()
            if state == "none":
                if ask("Add the chip key?", ["Made in the secure chip,", "locked for good.", "", "It replaces a Safe Signer", "key from before version 13."], "make it"):
                    ui.progress("Making the key", "in the chip", False)
                    find_curve(True)
                    note = "both keys made"
                else:
                    err = "refused"
            elif state != "ok":
                err = "the chip's P-256 key is locked by something else: this wedgie signs with one key"
        except Exception as e:
            sys.print_exception(e)
            err = "the chip key: %s" % e
    m = {"id": mid, "type": "pq_key", "pk": key, "scheme": SCHEME, "app": FW, "locked": locked, "curve": curve}
    if err:
        m["curve_error"] = err
    W.send(m)


def _locked(v):
    global locked
    locked = v
    save.store("locked", v)


def on_lock(mid):
    """A key whose secret can still be rewritten (the key and its Safe's money gone). The chip is asked, not the
    save. Locking is for good: a 3 second hold. The chip derives nothing before that hold: only its lock state
    is read (audit 12-10, A12)."""
    global note
    if not key:
        W.send({"id": mid, "type": "error", "error": "no key yet"})
        return
    ui.progress("Asking the chip", "", False)
    if not is_locked():
        if not ask("Lock the key?", ["For good. Nothing can ever", "change or erase it after:", "no app, no computer,", "not you."], "hold 3 seconds", 3000):
            W.send({"id": mid, "type": "refused"})
            return
        ui.progress("Locking the key", "", False)
        if not same_key():              # never "locked" for a key the chip doesn't hold
            W.send({"id": mid, "type": "error", "error": "the chip's key is not the saved one: not locked"})
            return
        lock_seed()
        if not same_key():
            note = "! locked, key changed"
            W.send({"id": mid, "type": "error", "error": "locked, but the chip now gives another key"})
            return
        note = "key locked"
    _locked(True)
    W.send({"id": mid, "type": "pq_lock", "locked": True})


# ---- USB -------------------------------------------------------------------------------------------

def handle(m):
    global dirty
    mid, t = m.get("id"), m.get("type")
    if t == "pq_key":
        W.send({"id": mid, "type": "pq_key", "pk": key, "scheme": SCHEME, "app": FW, "locked": locked, "curve": curve})
    elif t == "pq_lock":
        try:
            on_lock(mid)
        finally:
            _unload()
        dirty = True
    elif t == "pq_make":
        try:
            on_make(mid)
        finally:
            _unload()
        dirty = True
    elif t == "pq_sign":
        on_sign(mid, m.get("tx") or {})
        dirty = True
    elif t == "pq_data":
        on_data(mid, m)
    elif t == "pq_clear":
        on_clear(mid, m)
    elif t == "pq_review":              # a signed clear-review round: robot-checked descriptors
        import slhdsasafe_7730
        try:
            W.send({"id": mid, "type": "pq_review", "round": slhdsasafe_7730.take_review(m)})
        finally:
            _unclear()
    elif t == "hello":
        W.send(W.hello(mid, running="slhdsasafe", app=FW, pq=key, pq_scheme=SCHEME, pq_owner=owner or None, pq_curve=curve, pq_chunk=CHUNK, pq_raw=RAW,
                       pq_clear=clear_tag(),
                       pq_review=review_round()))
    else:                               # hello's cousins, shots, jobs, open: the slot's
        import slot
        _lend()                         # the slot's answer can be one long line (a firmware update's check of its
        try:                            # files: 2.4 KB), and with the signer loaded no piece of heap was that long
            slot.handle(m)              # (tools/chipprobe.mjs, 12-08). A kept block goes back for it
        finally:
            _keep()
        dirty = True


def pump():
    """One request per call, read through the one line reader (wedgie.lines)."""
    global dirty
    R = W.lines()
    try:
        line = R.pump(_poll)
    except MemoryError:                 # no piece of the heap for the line's copy: it is lost. Say so, never die
        print("slhdsasafe: a line, no room: a kept block back")
        _lend()
        W.send({"type": "error", "error": "no memory to read that: send it again"})
        return
    if R.intr:                          # a Ctrl-C while sealed: the red question (hatch.py)
        R.intr = False
        if W.SEALED and not W.is_open():
            try:
                import hatch
                ok = hatch.ctrl_c()
            except Exception as e:
                sys.print_exception(e)
                ok = False
            if ok:
                raise KeyboardInterrupt
            dirty = True
    if line is False:
        W.send({"type": "error", "error": "line too long"})
    elif line and line.strip():
        m = None
        for left in (1, 0):             # no memory to take a long line apart (a bundle's piece): once more, with
            try:                        # a kept block given back (tools/pqreal.mjs, 12-07: a USDC send read red)
                m = json.loads(line)
                break
            except MemoryError:
                print("slhdsasafe: a long line, no room: a kept block back, once more")
                _lend()
            except Exception:
                break
        if m is None:
            line = None
            gc.collect()
            W.send({"type": "error", "error": "bad json"})
            return
        line = None
        if not isinstance(m, dict):
            return
        try:
            handle(m)
        except (KeyboardInterrupt, SystemExit):
            raise
        except Exception as e:
            dirty = True
            W.failed(m.get("id"), e)
        gc.collect()
        m = None
        _keep()                         # again, with the request and all it made gone: right after a signing its
                                        # own leftovers (the key's bytes, the answer) could sit in the hole, the
                                        # 6.6 KB block did not come back and the next bundle was refused
                                        # (tools/pqreal.mjs, 12-09: "bad clear piece")


def _names():
    """Every module a signing loads, loaded once now and dropped: their names are then in MicroPython's table of
    names. That table grows by doubling, and its next size (1280 names) is one block of 8.7 KB, kept for good.
    It used to grow at the first signing, wherever the last new name came up: in the chip's driver ("MemoryError:
    allocating 1280 bytes" is 1280 names, not bytes: version 10 on a real wedgie, Austin, 12-06) or in the reader
    (version 11: no block that big, so "add an owner" came up as the red "can't read this"). Now it grows here,
    while the heap is whole, and a signing adds no name. tools/pqreal.mjs in wedgie-dev runs both, the drive on."""
    was = list(sys.modules)
    for m in ("optiga", "slhdsasafe_key", "slhdsasafe_7730", "slhdsasafe_8362", "slhdsasafe_wire", "slhdsasafe_book", "slhdsasafe_read",
              "slhdsasafe_addr", "slhdsasafe_keccak", "slhdsasafe_blockie", "slhdsasafe_icons", "slhdsasafe_roots", "loader", "hashlib",
              "slot", "hatch"):
        try:
            __import__(m)
        except Exception as e:
            print("slhdsasafe: names:", m, e)
        for k in list(sys.modules):
            if k not in was:
                sys.modules.pop(k)
        gc.collect()


def run():
    global d, keys, _poll, dirty, note
    try:                                # the signer: 7 KB of machine code in one block, never given back.
        import slhdsasafe_slh               # Taken now, while the heap is whole: at the first signing it found no
    except MemoryError:                 # block that big after the second key was made (Austin, 12-05:
        pass                            # "MemoryError: allocating 7572 bytes" on a real wedgie)
    _names()
    d = L.LCD()
    keys = L.Keys(physical=True)
    _poll = select.poll()
    _poll.register(sys.stdin, select.POLLIN)
    _keep()                             # the bundle's and the data's blocks, while the heap is whole
    try:
        find_key()
    except Exception as e:              # no chip answered, or it said no: no key
        print("slhdsasafe: no key:", e)
    find_owner()
    W.send(W.hello(None, type="ready", running="slhdsasafe", app=FW, pq=key, pq_scheme=SCHEME, pq_owner=owner or None, pq_curve=curve, pq_chunk=CHUNK, pq_raw=RAW,
                       pq_clear=clear_tag(),
                   pq_review=review_round()))
    while True:
        if "A" in keys.pressed() and not key:      # a real press (Keys(physical=True)): the key is started here
            try:
                on_make(None)
            except Exception as e:
                sys.print_exception(e)
                note = "! no key made"
            finally:
                _unload()
            dirty = True
        pump()
        if dirty:
            draw_home()
            dirty = False
        time.sleep_ms(20)
