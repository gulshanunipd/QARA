"""Minimal #ifdef/#elif defined()/#else/#endif preprocessor for aisemes.pv variants."""
import re, sys
src, flag = sys.argv[1], (sys.argv[2] if len(sys.argv) > 2 else "")
out, stack = [], []   # stack of (active_now, branch_taken)
for line in open(src):
    s = line.strip()
    m = re.match(r"#ifdef (\w+)", s) or re.match(r"#elif defined\((\w+)\)", s)
    if s.startswith("#ifdef"):
        t = m.group(1) == flag; stack.append([t, t]); continue
    if s.startswith("#elif"):
        t = (not stack[-1][1]) and m.group(1) == flag; stack[-1] = [t, stack[-1][1] or t]; continue
    if s == "#else":
        stack[-1] = [not stack[-1][1], True]; continue
    if s == "#endif":
        stack.pop(); continue
    if all(a for a, _ in stack):
        out.append(line)
sys.stdout.write("".join(out))
