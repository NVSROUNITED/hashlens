#!/usr/bin/env python3
"""Build src/data/hashcat.json, the catalogue of hash formats, from hashcat's own module sources (MIT).

usage: python3 scripts/build-catalog.py path/to/hashcat-8.x path/to/hashcat-7.x

Each row is [mode, name, category, example, old mode]. hashcat 8 renumbered some modes, so the last
column holds the hashcat 7 number when it differs, or 0 when the format is new in hashcat 8.
Digests, salts and other fields longer than 64 characters are shortened to <kind+length>, e.g. <h1024>.
"""
import ast, glob, json, os, re, sys

LABELS = {"RAW_HASH": "Raw hash", "RAW_HASH_SALTED": "Salted hash", "RAW_HASH_AUTHENTICATED": "HMAC", "RAW_CHECKSUM": "Checksum",
          "RAW_CIPHER_KPA": "Cipher", "GENERIC_KDF": "Key derivation", "OS": "Operating system", "FDE": "Disk encryption", "FBE": "File encryption",
          "NETWORK_PROTOCOL": "Network protocol", "NETWORK_SERVER": "Network device", "CRYPTOCURRENCY_WALLET": "Crypto wallet",
          "PASSWORD_MANAGER": "Password manager", "EAS": "Enterprise software", "ARCHIVE": "Archive", "DOCUMENTS": "Document",
          "FORUM_SOFTWARE": "Forum and CMS", "DATABASE_SERVER": "Database", "PRIVATE_KEY": "Private key", "FRAMEWORK": "Web framework",
          "MESSAGING": "Messaging", "RFID": "RFID", "APPLICATION_DATABASE": "Application", "OTP": "One-time password"}
SKIP = {"PLAIN", "USER_DEFINED"}
STR = r'"(?:[^"\\]|\\.)*"'

def modules(root):
    for f in sorted(glob.glob(os.path.join(root, "src/modules/module_*.c"))):
        s = open(f, errors="replace").read()
        def field(n):
            m = re.search(r"\*\s*" + n + r"\s*=\s*((?:" + STR + r"\s*)+)", s)
            return "".join(ast.literal_eval(p) for p in re.findall(STR, m[1])) if m else ""
        cat = re.search(r"HASH_CATEGORY\s*=\s*HASH_CATEGORY_(\w+)", s)
        yield int(re.search(r"module_(\d+)\.c", f)[1]), field("HASH_NAME"), cat[1] if cat else "", field("ST_HASH")

def shorten(m):
    t = m[0]
    kind = "h" if re.fullmatch(r"[0-9a-fA-F]+", t) else "b" if re.fullmatch(r"[A-Za-z0-9+/=._-]+", t) else "t"
    return f"<{kind}{len(t)}>"

old = {}
for mode, name, _, ex in modules(sys.argv[2]):
    old[name] = mode
rows = []
for mode, name, cat, ex in modules(sys.argv[1]):
    if cat in SKIP or "Bridged" in name:
        continue
    if len(ex) > 180:
        ex = re.sub(r"[^$*:#|.{}]{65,}", shorten, ex)
    prev = old.get(name, 0)
    rows.append([mode, name, LABELS[cat], ex] + ([] if prev == mode else [prev]))
out = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src/data/hashcat.json")
open(out, "w").write("[\n" + ",\n".join(json.dumps(r, ensure_ascii=False, separators=(",", ":")) for r in rows) + "\n]\n")
print(len(rows), "formats,", os.path.getsize(out), "bytes")
