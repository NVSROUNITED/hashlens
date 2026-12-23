#!/usr/bin/env python3
"""Make tests/vectors.json with independent implementations: hashlib, PyCryptodome, cryptography and passlib.

usage: python3 scripts/make-vectors.py     (pip install pycryptodome cryptography passlib)
"""
import base64, hashlib, hmac, json, os, zlib
from Crypto.Cipher import AES, ARC4, Blowfish, ChaCha20, ChaCha20_Poly1305, DES, DES3, Salsa20
from Crypto.Hash import BLAKE2b, MD2, MD4, RIPEMD160, keccak, SHA512, SHAKE128, SHAKE256, KangarooTwelve, TurboSHAKE128
from Crypto.Util.Padding import pad
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import passlib.hash as P

MSGS = ["", "abc", "The quick brown fox jumps over the lazy dog", "é ✓ hash", "x" * 1000]
hashes = {}
def add(name, fn): hashes[name] = [fn(m.encode()) for m in MSGS]
for our, py in dict(md5="md5", sha1="sha1", sha224="sha224", sha256="sha256", sha384="sha384", sha512="sha512", sha512_224="sha512_224", sha512_256="sha512_256",
                    sha3_224="sha3_224", sha3_256="sha3_256", sha3_384="sha3_384", sha3_512="sha3_512", sm3="sm3", blake2b512="blake2b", blake2s256="blake2s", ripemd160="ripemd160").items():
    add(our, lambda b, py=py: hashlib.new(py, b).hexdigest())
add("md2", lambda b: MD2.new(b).hexdigest()); add("md4", lambda b: MD4.new(b).hexdigest())
add("ntlm", lambda b: MD4.new(b.decode().encode("utf-16le")).hexdigest())
add("sha256d", lambda b: hashlib.sha256(hashlib.sha256(b).digest()).hexdigest())
for n in (224, 256, 384, 512): add(f"keccak_{n}", lambda b, n=n: keccak.new(digest_bits=n, data=b).hexdigest())
add("shake128", lambda b: SHAKE128.new(b).read(32).hex()); add("shake256", lambda b: SHAKE256.new(b).read(64).hex())
add("kt128", lambda b: KangarooTwelve.new(b).read(32).hex()); add("turboshake128", lambda b: TurboSHAKE128.new(data=b).read(32).hex())
for n in (160, 256, 384): add(f"blake2b{n}", lambda b, n=n: hashlib.blake2b(b, digest_size=n // 8).hexdigest())
add("blake2s128", lambda b: hashlib.blake2s(b, digest_size=16).hexdigest())
add("crc32", lambda b: f"{zlib.crc32(b):08x}"); add("adler32", lambda b: f"{zlib.adler32(b):08x}")

macs = [[a, k, "message", hmac.new(k.encode(), b"message", py).hexdigest()] for a, py in [("md5", "md5"), ("sha1", "sha1"), ("sha256", "sha256"), ("sha512", "sha512"), ("sha3_256", "sha3_256"), ("sm3", "sm3")] for k in ("key", "k" * 200)]

pws = ["password", "Hashcat!9", "é ✓ long passphrase that goes past sixteen"]
pw = []
for w in pws:
    for f, h in dict(md5crypt=P.md5_crypt, apr1=P.apr_md5_crypt, sha256crypt=P.sha256_crypt.using(rounds=5000), sha512crypt=P.sha512_crypt.using(rounds=1234), phpass=P.phpass.using(rounds=8),
                     argon2id=None, scrypt=P.scrypt.using(rounds=10), django=P.django_pbkdf2_sha256.using(rounds=1000), pbkdf2=P.pbkdf2_sha512.using(rounds=1000), grub2=P.grub_pbkdf2_sha512.using(rounds=1000),
                     mysql41=P.mysql41, mysql323=P.mysql323, mssql2005=P.mssql2005, oracle11=P.oracle11, ldap_md5=P.ldap_md5, ldap_smd5=P.ldap_salted_md5, ldap_sha=P.ldap_sha1, ldap_ssha=P.ldap_salted_sha1,
                     cisco7=P.cisco_type7, ntlm=P.nthash).items():
        if h: pw.append([f, w, h.hash(w), {}])
    pw.append(["dcc", w, P.msdcc.hash(w, user="Admin") + ":admin", {}]); pw.append(["dcc2", w, "$DCC2$10240#admin#" + P.msdcc2.hash(w, user="Admin"), {}])
    pw.append(["postgres", w, P.postgres_md5.hash(w, user="bob"), {"user": "bob"}])
for w in ("password", "Hash9!"):
    pw.append(["lm", w, P.lmhash.hash(w), {}]); pw.append(["descrypt", w, P.des_crypt.hash(w), {}])

key, iv, msg = bytes(range(32)), bytes(range(100, 124)), "Attack at dawn. Bring é and ✓ too.".encode()
C = []
def c(i, m, k, v, ct): C.append([i, m, k.hex(), v.hex(), msg.hex(), ct.hex()])
for k in (16, 24, 32):
    c("aes", "ECB", key[:k], b"", AES.new(key[:k], AES.MODE_ECB).encrypt(pad(msg, 16)))
    c("aes", "CBC", key[:k], iv[:16], AES.new(key[:k], AES.MODE_CBC, iv[:16]).encrypt(pad(msg, 16)))
c("aes", "CTR", key, iv[:16], AES.new(key, AES.MODE_CTR, nonce=b"", initial_value=iv[:16]).encrypt(msg))
c("aes", "CFB", key, iv[:16], AES.new(key, AES.MODE_CFB, iv[:16], segment_size=128).encrypt(msg)); c("aes", "OFB", key, iv[:16], AES.new(key, AES.MODE_OFB, iv[:16]).encrypt(msg))
c("aes", "GCM", key, iv[:12], b"".join(AES.new(key, AES.MODE_GCM, iv[:12]).encrypt_and_digest(msg)))
c("chacha20", "Poly1305", key, iv[:12], b"".join(ChaCha20_Poly1305.new(key=key, nonce=iv[:12]).encrypt_and_digest(msg)))
c("xchacha20", "Poly1305", key, iv, b"".join(ChaCha20_Poly1305.new(key=key, nonce=iv).encrypt_and_digest(msg)))
c("chacha20", "Stream", key, iv[:12], ChaCha20.new(key=key, nonce=iv[:12]).encrypt(msg)); c("salsa20", "Stream", key, iv[:8], Salsa20.new(key, iv[:8]).encrypt(msg))
c("rc4", "Stream", key[:16], b"", ARC4.new(key[:16]).encrypt(msg))
k3 = DES3.adjust_key_parity(bytes(range(1, 25)))
for i, mod, k in (("des", DES, key[1:9]), ("des3", DES3, k3), ("blowfish", Blowfish, key[:16])):
    c(i, "ECB", k, b"", mod.new(k, mod.MODE_ECB).encrypt(pad(msg, 8))); c(i, "CBC", k, iv[:8], mod.new(k, mod.MODE_CBC, iv[:8]).encrypt(pad(msg, 8)))
    c(i, "CTR", k, iv[:8], mod.new(k, mod.MODE_CTR, nonce=b"", initial_value=iv[:8]).encrypt(msg)); c(i, "OFB", k, iv[:8], mod.new(k, mod.MODE_OFB, iv[:8]).encrypt(msg))
    c(i, "CFB", k, iv[:8], mod.new(k, mod.MODE_CFB, iv[:8], segment_size=64).encrypt(msg))
for m, mm in (("ECB", modes.ECB()), ("CBC", modes.CBC(iv[:16])), ("CTR", modes.CTR(iv[:16]))):
    e = Cipher(algorithms.SM4(key[:16]), mm).encryptor()
    c("sm4", m, key[:16], b"" if m == "ECB" else iv[:16], e.update(msg if m == "CTR" else pad(msg, 16)) + e.finalize())
codecs = {n: f(msg).decode() for n, f in dict(base64=base64.b64encode, base64url=lambda b: base64.urlsafe_b64encode(b).rstrip(b"="), base32=base64.b32encode, base32hex=base64.b32hexencode, ascii85=base64.a85encode, base85=base64.b85encode).items()}
out = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tests/vectors.json")
json.dump(dict(messages=MSGS, hashes=hashes, macs=macs, passwords=pw, ciphers=C, codecs=codecs, codecInput=msg.hex()), open(out, "w"), ensure_ascii=False, indent=0)
print(len(hashes), "hashes,", len(pw), "password hashes,", len(C), "ciphertexts")
