# Hashlens

Paste something unknown and find out what it is. Hashlens identifies hashes, ciphers, encodings, keys and tokens, and creates, checks and decrypts them too. It runs in the browser on a computer or a phone, and nothing you enter leaves the page.

![Hashlens identifying a Linux password hash](docs/identify.png)

## What it does

| Tool | What you get |
| --- | --- |
| **Identify** | 776 hash formats with hashcat modes and John the Ripper names, plus JWTs, PEM and SSH keys, crypto addresses, API keys, UUIDs, nested encodings, ciphertext, classical ciphers and encrypted files. Shows which part is the scheme, salt and digest. Paste many lines to sort a whole list. |
| **Hash** | 161 algorithms for text and files: MD2, MD4, MD5, NTLM, SHA-0 to SHA-3, Keccak, BLAKE, RIPEMD, Whirlpool, Tiger, HAVAL, SM3, GOST, the SHA-3 competition entries, CRCs and fast hashes. HMAC and checksum comparison included. |
| **Passwords** | 36 formats: NTLM, LM, MS Cache, bcrypt, Argon2id, scrypt, sha512crypt, WordPress, Django, MySQL, PostgreSQL, MSSQL, Oracle, LDAP, Cisco and more. Create them, or check a password against one. |
| **Encrypt** | AES (GCM, GCM-SIV, CBC, CTR, CFB, OFB, ECB), ChaCha20, XChaCha20, Salsa20, SM4, Kuznyechik, Magma, 3DES, Blowfish, DES, RC4 and others. Passphrase mode uses the `openssl enc` container. |
| **Keys** | RSA, ECDSA, Ed25519 and X25519 key pairs as PEM, JWK and SSH. Sign, verify, and RSA-OAEP encryption. |
| **Encode** | 23 encodings side by side, 13 classical ciphers, and a breaker for Caesar and Vigenère. |
| **Library** | Every listed hash format with an example. hashcat 8 renumbered 70 modes, so the older numbers are shown as well. |

Many hashes look identical: 32 hex digits can be MD5, NTLM, MD4 and others. Hashlens ranks what fits and says how sure it is. If you know the original text, **Confirm** tries every algorithm and tells you which one it really was.

## Run it

You need [Node.js](https://nodejs.org) 22 or newer.

```sh
npm install
npm run dev       # start a local server
npm run build     # write dist/index.html
npm test          # run the test suite
```

The build is one self-contained file, `dist/index.html`. Open it from disk, copy it to another device, or put it on any web host. It makes no network requests.

To host it on GitHub Pages, set **Settings > Pages > Source** to "GitHub Actions", then run the **Publish to GitHub Pages** workflow. A private repository needs a paid GitHub plan for Pages.

## How it is checked

The tests compare results with independent implementations: Python's hashlib, PyCryptodome, cryptography and passlib, the `openssl` command, published check values, and hashcat's self-test hashes. TurboSHAKE256, Kupyna-384 and -512, a few other rarely used variants, and GCM-SIV have only round-trip or size checks.

## Limits

- It identifies and verifies. It does not crack passwords.
- Algorithms written in plain JavaScript are skipped for files over 4 MB.
- JavaScript cannot promise constant-time cryptography. For protecting real secrets, use a dedicated tool such as [age](https://age-encryption.org).
- Only use it on data you own or have permission to test.

## Layout

```
src/core/     algorithms, identification, ciphers (no interface code)
src/data/     hashcat format catalogue, sphlib as WebAssembly
src/ui/       the interface (Preact)
src/worker.ts runs heavy work in the background
scripts/      rebuild the catalogue, the WebAssembly module and the test vectors
```

## Licence

MIT. See [NOTICE.md](NOTICE.md) for the projects this builds on.
