#!/usr/bin/env python3
"""Every question written out in slhdsasafe.py fits its screen (ask() raises "too much to show" otherwise, and
the chip test never sees the questions it stubs). Version 8 shipped "Add the chip key?" one pixel too tall.
    python3 tools/test_ask.py"""
import ast, os, sys

src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "slhdsasafe.py")).read()


def wrap(s, n):                         # ui.wrap: whole words, lines of at most n
    out, cur = [], ""
    for w in s.split():
        if cur and len(cur) + 1 + len(w) > n:
            out.append(cur)
            cur = w
        else:
            cur = (cur + " " + w) if cur else w
    return out + ([cur] if cur else [])


def lists(n):                           # every list of plain strings an argument can be (both sides of an if)
    if isinstance(n, ast.IfExp):
        return lists(n.body) + lists(n.orelse)
    if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):      # a list + (one of several): each sum.
        return [a + b for a in lists(n.left) for b in lists(n.right)]  # Version 1's "Make a new key?" was one,
                                                                    # unchecked, 2 lines too tall (Austin, 12-12)
    try:
        return [ast.literal_eval(n)]
    except Exception:
        return []


bad = seen = 0
for c in ast.walk(ast.parse(src)):
    if not (isinstance(c, ast.Call) and getattr(c.func, "id", "") == "ask" and len(c.args) >= 2):
        continue
    look = ast.literal_eval(c.args[4]) if len(c.args) > 4 and isinstance(c.args[4], ast.Constant) else 0
    for q in lists(c.args[0]):
        big = wrap(q, 15) if isinstance(q, str) else q
        for lines in lists(c.args[1]):
            seen += 1
            y = (42 if look == 2 else 56) + 24 * len(big) + (6 if big else 0) + 13 * len(lines)
            wide = [s for s in big if len(s) > 15] + [s for s in lines if len(s if isinstance(s, str) else s[0]) > 28]
            if y > 187 or wide:
                bad += 1
                print("FAIL line %d: %r %s" % (c.lineno, q, "too wide: %r" % wide if wide else "ends at y=%d, the most is 187" % y))
print("%d questions, %d too big" % (seen, bad))
sys.exit(1 if bad or not seen else 0)
