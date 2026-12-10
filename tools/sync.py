#!/usr/bin/env python3
"""The reader: Safe Signer's own (clawdbotatg/wedgie-safe), copied and renamed. One reader, never a second one.
Run after a Safe Signer release, then bump this app's version:
    python3 tools/sync.py [../wedgie-safe]
It copies the files below as slhdsasafe_*, points their imports at slhdsasafe, and compiles the big ones (.mpy).
    uv run --with mpy-cross==1.29.0.post2 python3 tools/sync.py --build     only compiles (after an edit here)
slhdsasafe_slh.mpy is not made here: it is wedgie-pq's mp/slh/slh.c, built there (-Os) and copied."""
import os, re, subprocess, sys

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
SRC = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "..", "wedgie-safe")
MODS = ("read", "7730", "8362", "book", "wire", "roots", "icons", "blockie", "key")
MPY = ("slhdsasafe", "slhdsasafe_addr", "slhdsasafe_key", "slhdsasafe_read", "slhdsasafe_7730", "slhdsasafe_8362", "slhdsasafe_book", "slhdsasafe_wire")
NAME = re.compile(r"\bsafe_(%s|keccak)\b" % "|".join(MODS))

def build():
    import mpy_cross
    for m in MPY:
        subprocess.run([mpy_cross.mpy_cross, "-s", m + ".py", "-o", os.path.join(HERE, m + ".mpy"), os.path.join(HERE, m + ".py")], check=True)


if "--build" in sys.argv:
    build()
    sys.exit(0)
sha = subprocess.run(["git", "-C", SRC, "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip()
for m in MODS:
    s = open(os.path.join(SRC, "safe_%s.py" % m)).read()
    s = NAME.sub(r"slhdsasafe_\1", s)
    s = re.sub(r"\bfrom safe import\b", "from slhdsasafe import", s)
    s = re.sub(r"\bimport safe as A\b", "import slhdsasafe as A", s)
    if re.search(r"\b(import safe\b|from safe\b)", s):
        sys.exit("safe_%s.py: an import of safe this script doesn't know" % m)
    with open(os.path.join(HERE, "slhdsasafe_%s.py" % m), "w") as f:
        f.write("# Copied from clawdbotatg/wedgie-safe %s (safe_%s.py) by tools/sync.py. Don't edit here.\n" % (sha, m) + s)
with open(os.path.join(SRC, "safe_icons.bin"), "rb") as a, open(os.path.join(HERE, "slhdsasafe_icons.bin"), "wb") as b:
    b.write(a.read())
build()
print("from wedgie-safe", sha)
