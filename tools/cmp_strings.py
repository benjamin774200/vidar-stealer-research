import json, sys
def load(p):
    d = json.load(open(p))["strings"]
    return d, set(s["text"] for s in d)
o, O = load(sys.argv[1]); a, A = load(sys.argv[2]); b, B = load(sys.argv[3]); c, C = load(sys.argv[4])
print("orig", len(O), "041485", len(A), "55e856", len(B), "af968c", len(C))
print("A^C (041485 vs af968c differ):", sorted(A ^ C)[:40])
print("kinds:", {k: sum(1 for s in a if s["kind"] == k) for k in set(s["kind"] for s in a)})
open(sys.argv[5] + "/new_in_041485.txt", "w").write("\n".join(repr(t) for t in sorted(A - O)))
open(sys.argv[5] + "/gone_from_orig.txt", "w").write("\n".join(repr(t) for t in sorted(O - A)))
open(sys.argv[5] + "/A_vs_B.txt", "w").write("ONLY 041485:\n" + "\n".join(repr(t) for t in sorted(A - B)) + "\n\nONLY 55e856:\n" + "\n".join(repr(t) for t in sorted(B - A)))
print("new in 041485 vs orig:", len(A - O), " gone:", len(O - A), " 041485-only vs 55e8:", len(A - B), " 55e8-only:", len(B - A))
