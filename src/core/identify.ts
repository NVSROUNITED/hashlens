import { sha256 } from "@noble/hashes/sha2.js";
import { keccak_256 } from "@noble/hashes/sha3.js";
import type { Safety } from "./algos";
import { entropy, equal, fromUtf8, hex, readable, unb64, unhex, utf8, latin1 } from "./bytes";
import { isPopular, matchModes, modeInfo, type Mode } from "./catalog";
import { atbash, chi2, coincidence, crackCaesar, crackVigenere, englishness, wordScore } from "./classical";
import { codec } from "./codecs";
import { magic } from "./magic";

export type Level = "certain" | "likely" | "possible";
export type Role = "id" | "param" | "salt" | "digest" | "data" | "sep";
export interface Part { text: string; role: Role; label?: string }
export interface Finding {
  name: string;
  kind: string;
  level: Level;
  why: string;
  mode?: Mode;
  safety?: Safety;
  /** Decoded or recovered text. */
  output?: string;
}
export interface Report {
  input: string;
  findings: Finding[];
  /** The rest of the formats with the same shape, too many to rank usefully. */
  others: Mode[];
  parts: Part[];
  /** Encodings peeled off one after another. */
  layers: { name: string; text: string }[];
  facts: { length: number; charset: string; entropy: number; bytes?: number };
}

const p = (text: string, role: Role, label?: string): Part => ({ text, role, label });
const sep = (text: string) => p(text, "sep");

/* ---------- Anatomy: which piece of the string is which ---------- */

const ANATOMY: [RegExp, ...[Role, string?][]][] = [
  [/^(\$2[abxy]\$)(\d\d)(\$)(.{22})(.{31})$/, ["id", "bcrypt"], ["param", "Cost (log2 rounds)"], ["sep"], ["salt", "Salt"], ["digest", "Hash"]],
  [/^(\$wp\$2y\$)(\d\d)(\$)(.{22})(.{31})$/, ["id", "WordPress bcrypt"], ["param", "Cost"], ["sep"], ["salt", "Salt"], ["digest", "Hash"]],
  [/^(\$argon2(?:id|i|d)\$)(v=\d+)(\$)(m=\d+,t=\d+,p=\d+)(\$)([^$]+)(\$)([^$]+)$/, ["id", "Argon2"], ["param", "Version"], ["sep"], ["param", "Memory, passes, lanes"], ["sep"], ["salt", "Salt"], ["sep"], ["digest", "Hash"]],
  [/^(\$(?:1|5|6|apr1|md5|y|gy|7|8|9)\$)(rounds=\d+\$|j[./\w]+\$)?([^$]*)(\$)([^$]+)$/, ["id", "Scheme"], ["param", "Cost"], ["salt", "Salt"], ["sep"], ["digest", "Hash"]],
  [/^(\$[PHS]\$)(.)(.{8})(.+)$/, ["id", "Scheme"], ["param", "Rounds"], ["salt", "Salt"], ["digest", "Hash"]],
  [/^(0x0[12]00)([0-9a-f]{8})([0-9a-f]{40}(?:[0-9a-f]{40}|[0-9a-f]{88})?)$/i, ["id", "Version"], ["salt", "Salt"], ["digest", "Hash"]],
  [/^(S:)([0-9a-f]{40})([0-9a-f]{20})$/i, ["id", "Oracle 11g"], ["digest", "SHA-1"], ["salt", "Salt"]],
  [/^(SCRAM-SHA-256\$)(\d+)(:)([^$]+)(\$)([^:]+)(:)(.+)$/, ["id", "SCRAM"], ["param", "Iterations"], ["sep"], ["salt", "Salt"], ["sep"], ["digest", "Stored key"], ["sep"], ["data", "Server key"]],
  [/^(\{[^}]+\})(.+)$/, ["id", "Scheme"], ["digest", "Hash (and salt)"]],
  [/^(eyJ[\w-]*)(\.)([\w-]*)(\.)([\w-]*)$/, ["id", "Header"], ["sep"], ["data", "Payload"], ["sep"], ["digest", "Signature"]],
  [/^([^:]*)(:)(\d+)(:)([0-9a-f]{32})(:)([0-9a-f]{32})(:.*)$/i, ["param", "User"], ["sep"], ["param", "RID"], ["sep"], ["salt", "LM hash"], ["sep"], ["digest", "NTLM hash"], ["sep"]],
  [/^([^:]*)(::)([^:]*)(:)([0-9a-f]{16})(:)([0-9a-f]{32})(:)([0-9a-f]+)$/i, ["param", "User"], ["sep"], ["param", "Domain"], ["sep"], ["salt", "Server challenge"], ["sep"], ["digest", "NT proof"], ["sep"], ["data", "Client blob"]],
  [/^([^:]*)(::)([^:]*)(:)([0-9a-f]{48})(:)([0-9a-f]{48})(:)([0-9a-f]{16})$/i, ["param", "User"], ["sep"], ["param", "Domain"], ["sep"], ["salt", "LM response"], ["sep"], ["digest", "NT response"], ["sep"], ["salt", "Server challenge"]],
  [/^([0-9a-f]{8,}|\*[0-9a-f]{40})(:)(.+)$/i, ["digest", "Hash"], ["sep"], ["salt", "Salt"]],
  [/^(U2FsdGVkX1)(.{11})(.*)$/s, ["id", "Salted__"], ["salt", "Salt"], ["data", "Ciphertext"]],
];

const anatomy = (s: string): Part[] => {
  for (const [re, ...roles] of ANATOMY) {
    const m = s.match(re);
    if (m) return m.slice(1).flatMap((t, i) => (t ? [p(t, roles[i][0], roles[i][1])] : []));
  }
  if (/^\$[\w./-]+[$*]/.test(s)) {
    const bits = s.split(/([$*:#])/).filter(Boolean), out: Part[] = [], longest = Math.max(...bits.map((b) => b.length));
    let named = false;
    for (const b of bits) {
      if (/^[$*:#]$/.test(b)) out.push(sep(b));
      else if (!named) (named = true), out.push(p(b, "id", "Scheme"));
      else if (b.length === longest && b.length > 8) out.push(p(b, "digest", "Hash or data"));
      else out.push(b.length <= 7 || b.includes("=") ? p(b, "param", "Parameter") : p(b, "salt", "Salt or field"));
    }
    return out;
  }
  if (/^[0-9a-f]+$/i.test(s) && s.length >= 8) return [p(s, "digest", `${s.length} hex digits`)];
  return [p(s, "data", "Data")];
};

/* ---------- Hashes of nothing, which show up everywhere ---------- */

export const EMPTY: Record<string, string> = {
  d41d8cd98f00b204e9800998ecf8427e: "MD5", "31d6cfe0d16ae931b73c59d7e0c089c0": "NTLM and MD4", aad3b435b51404eeaad3b435b51404ee: "LM", aad3b435b51404ee: "LM half",
  da39a3ee5e6b4b0d3255bfef95601890afd80709: "SHA-1", e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855: "SHA-256",
  a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a: "SHA3-256", c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470: "Keccak-256",
  cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e: "SHA-512",
  "9c1185a5c5e9fc54612808977ee8f548b2258d31": "RIPEMD-160",
};

/* ---------- Tokens, keys and addresses ---------- */

const json = (s: string) => { try { return JSON.parse(fromUtf8(unb64(s), true)) as Record<string, unknown>; } catch { return null; } };
const show = (o: unknown) => JSON.stringify(o, null, 2);
const checksum58 = (s: string) => {
  try {
    const b = codec("base58").decode(s), body = b.slice(0, -4);
    return b.length > 5 && equal(sha256(sha256(body)).slice(0, 4), b.slice(-4)) ? body : null;
  } catch { return null; }
};
const JWS: Record<string, string> = { HS: "HMAC with SHA-", RS: "RSA PKCS#1 v1.5 with SHA-", PS: "RSA-PSS with SHA-", ES: "ECDSA with SHA-" };

type Hit = Omit<Finding, "level"> & { level?: Level };
const secret = (name: string): Hit => ({ name, kind: "API key", why: "The prefix is unique to this service. Treat it as a live secret: revoke it if it has leaked.", safety: "weak" });

const RULES: [RegExp, (m: RegExpMatchArray) => Hit | null][] = [
  // PEM and friends
  [/^-----BEGIN OPENSSH PRIVATE KEY-----([\s\S]+?)-----END/, (m) => {
    let enc = "";
    try { enc = latin1(unb64(m[1]).slice(0, 80)).includes("none") ? "It has no passphrase." : "It is protected by a passphrase (bcrypt KDF)."; } catch { /* truncated paste */ }
    return { name: "OpenSSH private key", kind: "Private key", why: `PEM header. ${enc}` };
  }],
  [/^PuTTY-User-Key-File-(\d): ([\w-]+)/, (m) => ({ name: `PuTTY private key, version ${m[1]}`, kind: "Private key", why: `The header names the key type: ${m[2]}.` })],
  [/^-----BEGIN PGP ([A-Z ]+)-----/, (m) => ({ name: `PGP ${m[1].toLowerCase()}`, kind: "PGP", why: "ASCII-armoured OpenPGP block." })],
  [/^-----BEGIN AGE ENCRYPTED FILE-----/, () => ({ name: "age encrypted file", kind: "Ciphertext", why: "ASCII-armoured age file: X25519 or scrypt with ChaCha20-Poly1305.", safety: "secure" })],
  [/^-----BEGIN ([A-Z0-9 ]+)-----/, (m) => {
    const t = m[1], enc = t.startsWith("ENCRYPTED") || /Proc-Type: 4,ENCRYPTED/.test(m.input!);
    const what: Record<string, string> = { "RSA PRIVATE KEY": "RSA private key (PKCS#1)", "EC PRIVATE KEY": "Elliptic-curve private key (SEC 1)", "DSA PRIVATE KEY": "DSA private key", "PRIVATE KEY": "Private key (PKCS#8)", "ENCRYPTED PRIVATE KEY": "Encrypted private key (PKCS#8)", "PUBLIC KEY": "Public key (SPKI)", "RSA PUBLIC KEY": "RSA public key (PKCS#1)", CERTIFICATE: "X.509 certificate", "CERTIFICATE REQUEST": "Certificate signing request", PKCS7: "PKCS#7 bundle", "DH PARAMETERS": "Diffie-Hellman parameters" };
    const dek = m.input!.match(/DEK-Info: ([\w-]+)/)?.[1];
    return { name: what[t] ?? `PEM block: ${t.toLowerCase()}`, kind: /PRIVATE/.test(t) ? "Private key" : /PUBLIC/.test(t) ? "Public key" : "Certificate", why: `PEM header.${enc ? ` The key is encrypted${dek ? ` with ${dek}` : ""}.` : /PRIVATE/.test(t) ? " The key is not encrypted, so keep it safe." : ""}` };
  }],
  [/^(ssh-(rsa|dss|ed25519)|ecdsa-sha2-\S+|sk-\S+@openssh\.com) AAAA[\w+/=]+/, (m) => ({ name: `SSH public key (${m[1].replace("ssh-", "")})`, kind: "Public key", why: "OpenSSH one-line public key. Safe to share." })],
  [/^AGE-SECRET-KEY-1[A-Z0-9]{58}$/, () => ({ name: "age secret key", kind: "Private key", why: "X25519 private key for age." })],
  [/^age1[a-z0-9]{58}$/, () => ({ name: "age recipient", kind: "Public key", why: "X25519 public key for age." })],
  [/^\{\s*"[\s\S]*"kty"\s*:\s*"(\w+)"/, (m) => ({ name: `JSON Web Key (${m[1]})`, kind: "Key", why: /"(d|k)"\s*:/.test(m.input!) ? "It holds a private or secret part." : "Public part only." })],

  // Tokens
  [/^(eyJ[\w-]+)\.(eyJ[\w-]*|[\w-]*)\.([\w-]*)$/, (m) => {
    const h = json(m[1]), alg = String(h?.alg ?? "");
    if (!h || !("alg" in h)) return null;
    const how = JWS[alg.slice(0, 2)] ? JWS[alg.slice(0, 2)] + alg.slice(2) : alg === "none" ? "no signature at all" : alg;
    return { name: "JSON Web Token (JWT)", kind: "Token", why: `Three Base64url parts. Signed with ${how}.`, mode: alg.startsWith("HS") ? modeInfo(16500) : undefined, safety: alg === "none" ? "broken" : undefined, output: `${show(h)}\n${show(json(m[2]))}` };
  }],
  [/^(eyJ[\w-]+)\.([\w-]*)\.([\w-]+)\.([\w-]+)\.([\w-]+)$/, (m) => { const h = json(m[1]); return h && { name: "Encrypted JWT (JWE)", kind: "Token", why: `Five parts. Key: ${String(h.alg)}, content: ${String(h.enc)}.`, output: show(h) }; }],
  [/^v([1-4])\.(local|public)\.[\w-]+(\.[\w-]+)?$/, (m) => ({ name: `PASETO v${m[1]}.${m[2]}`, kind: "Token", why: m[2] === "local" ? "Encrypted with a shared key." : "Signed, readable by anyone.", safety: "secure" })],
  [/^gAAAAA[\w-]{50,}={0,2}$/, (m) => {
    const b = unb64(m[0]), t = Number(new DataView(b.buffer, 1, 8).getBigUint64(0));
    return { name: "Fernet token", kind: "Ciphertext", why: `AES-128-CBC with HMAC-SHA256, from Python's cryptography package. Created ${new Date(t * 1000).toISOString().slice(0, 16).replace("T", " ")} UTC.`, mode: modeInfo(40083), safety: "secure" };
  }],
  [/^(eyJ[\w-]+|\.eJ[\w-]+)\.([\w-]{6})\.([\w-]{27})$/, (m) => ({ name: "Flask session cookie", kind: "Token", why: "Signed JSON, timestamp, then an HMAC-SHA1. Anyone can read it.", mode: modeInfo(40056), output: m[1][0] === "." ? undefined : show(json(m[1])) })],
  [/^\$ANSIBLE_VAULT;([\d.]+);(\w+)/, (m) => ({ name: `Ansible Vault ${m[1]}`, kind: "Ciphertext", why: `The header names the cipher: ${m[2]}. The key comes from PBKDF2-SHA256.` })],
  [/^vault:v(\d+):[\w+/=]+$/, (m) => ({ name: "HashiCorp Vault transit ciphertext", kind: "Ciphertext", why: `Encrypted by key version ${m[1]}.` })],
  [/^ENC\[(AES256_GCM|PKCS7|GPG),/, (m) => ({ name: m[1] === "AES256_GCM" ? "SOPS encrypted value" : "Hiera eyaml value", kind: "Ciphertext", why: `Marked ENC[${m[1]}].` })],
  [/^ENC\([\w+/=]+\)$/, () => ({ name: "Jasypt encrypted value", kind: "Ciphertext", why: "ENC(...) is how Spring and Jasypt mark encrypted settings." })],
  [/^U2FsdGVkX1[\w+/\s]+=*$/, () => ({ name: "OpenSSL encrypted data (Base64)", kind: "Ciphertext", why: "Decodes to Salted__ plus an 8-byte salt. Made by `openssl enc -a` or CryptoJS with a passphrase. Open it under Encrypt, passphrase mode." })],
  [/^otpauth:\/\/(totp|hotp)\/([^?]+)\?.*secret=([A-Z2-7]+)/i, (m) => ({ name: `${m[1].toUpperCase()} two-factor setup link`, kind: "Secret", why: `Account ${decodeURIComponent(m[2])}. Anyone with this link can make your codes.` })],
  [/^eyJpdiI6[\w+/=]+$/, () => ({ name: "Laravel encrypted value", kind: "Ciphertext", why: "Base64 JSON with iv, value and mac: AES-CBC with HMAC-SHA256." })],

  // Service keys
  [/^(AKIA|ASIA)[A-Z0-9]{16}$/, () => secret("AWS access key ID")],
  [/^(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_\w{60,})$/, () => secret("GitHub token")],
  [/^glpat-[\w.-]{20,}$/, () => secret("GitLab personal token")],
  [/^AIza[\w-]{35}$/, () => secret("Google API key")],
  [/^xox[abeoprs]-[\w-]{10,}$/, () => secret("Slack token")],
  [/^(sk|pk|rk)_(live|test)_\w{16,}$/, () => secret("Stripe key")],
  [/^npm_\w{36}$/, () => secret("npm token")],
  [/^SG\.[\w-]{22}\.[\w-]{43}$/, () => secret("SendGrid key")],

  // Addresses and wallet keys
  [/^0x[0-9a-f]{40}$/i, (m) => {
    const a = m[0].slice(2), plain = a === a.toLowerCase() || a === a.toUpperCase();
    const h = hex(keccak_256(utf8(a.toLowerCase()))), ok = [...a].every((c, i) => /\d/.test(c) || (parseInt(h[i], 16) > 7) === (c === c.toUpperCase()));
    return { name: "Ethereum address", kind: "Address", level: ok ? "certain" : "likely", why: plain ? "0x and 40 hex digits: the last 20 bytes of a Keccak-256 hash." : ok ? "The mixed-case checksum (EIP-55) is correct." : "The shape fits but the mixed-case checksum is wrong. Check for a typo." };
  }],
  [/^0x[0-9a-f]{64}$/i, () => ({ name: "Ethereum transaction hash or private key", kind: "Address", level: "likely", why: "0x and 32 bytes. Never share it if it is a private key." })],
  [/^(bc1|tb1|ltc1)([02-9ac-hj-np-z]{11,87})$/, (m) => ({ name: `${m[1] === "ltc1" ? "Litecoin" : m[1] === "tb1" ? "Bitcoin testnet" : "Bitcoin"} ${m[2][0] === "p" ? "Taproot" : "SegWit"} address`, kind: "Address", why: m[2][0] === "p" ? "Bech32m text of an X-only public key." : "Bech32 text of a hashed public key or script." })],
  [/^[1-9A-HJ-NP-Za-km-z]{25,112}$/, (m) => {
    const b = checksum58(m[0]);
    if (!b) return null;
    const by: Record<number, string> = { 0: "Bitcoin address (P2PKH)", 5: "Bitcoin address (P2SH)", 0x6f: "Bitcoin testnet address", 0x30: "Litecoin address", 0x1e: "Dogecoin address", 0x41: "TRON address", 0x4c: "Dash address" };
    if (b.length === 21) return { name: by[b[0]] ?? `Base58Check address (version ${b[0]})`, kind: "Address", why: "The built-in double SHA-256 checksum is correct." };
    if ((b.length === 33 || b.length === 34) && (b[0] === 0x80 || b[0] === 0xef)) return { name: "Bitcoin private key (WIF)", kind: "Private key", why: "The checksum is correct. Anyone who sees this can spend the coins." };
    if (b.length === 78) return { name: m[0].slice(1, 4) === "prv" ? "Extended private key (BIP32)" : "Extended public key (BIP32)", kind: m[0].slice(1, 4) === "prv" ? "Private key" : "Public key", why: "The checksum is correct. It derives a whole wallet." };
    if (b.length === 39 && b[0] === 1) return { name: "Encrypted Bitcoin key (BIP38)", kind: "Ciphertext", why: "The checksum is correct. Protected by a passphrase with scrypt and AES.", mode: modeInfo(44300) };
    return { name: "Base58Check data", kind: "Encoding", why: "The built-in double SHA-256 checksum is correct." };
  }],
  [/^(Qm[1-9A-HJ-NP-Za-km-z]{44}|bafy[a-z2-7]{55})$/, () => ({ name: "IPFS content ID", kind: "Identifier", why: "A SHA-256 multihash of the content." })],

  // Identifiers and labelled digests
  [/^([0-9a-f]{8})-([0-9a-f]{4})-([0-9a-f])([0-9a-f]{3})-([0-9a-f]{4})-([0-9a-f]{12})(?::[0-9a-f-]{36})?$/i, (m) => {
    const how: Record<string, string> = { 1: "time and MAC address", 3: "MD5 of a name", 4: "random", 5: "SHA-1 of a name", 6: "reordered time", 7: "Unix time plus random" };
    return { name: `UUID version ${m[3]}`, kind: "Identifier", why: `Built from ${how[m[3]] ?? "an unknown method"}.`, mode: m[3] === "3" ? modeInfo(40004) : m[3] === "5" ? modeInfo(40005) : undefined };
  }],
  [/^(sha(?:256|384|512))-([\w+/]+={0,2})$/, (m) => ({ name: `Subresource Integrity (${m[1].toUpperCase().replace("SHA", "SHA-")})`, kind: "Hash", why: "The Base64 digest browsers check scripts and styles against.", safety: "secure" })],
  [/^SHA256:[\w+/]{43}$/, () => ({ name: "SSH key fingerprint (SHA-256)", kind: "Hash", why: "What ssh-keygen -l prints.", safety: "secure" })],
  [/^(?:MD5:)?([0-9a-f]{2}:){15}[0-9a-f]{2}$/i, () => ({ name: "MD5 fingerprint", kind: "Hash", why: "16 bytes split by colons, as older SSH and TLS tools print.", safety: "broken" })],
  [/^([0-9a-f]{2}:){19}[0-9a-f]{2}$/i, () => ({ name: "SHA-1 fingerprint", kind: "Hash", why: "20 bytes split by colons, as certificate tools print.", safety: "broken" })],
  [/^([0-9a-f]{2}:){31}[0-9a-f]{2}$/i, () => ({ name: "SHA-256 fingerprint", kind: "Hash", why: "32 bytes split by colons, as certificate tools print.", safety: "secure" })],
  [/^(sha256|sha512|sha1|md5):([0-9a-f]+)$/i, (m) => ({ md5: 32, sha1: 40, sha256: 64, sha512: 128 }[m[1].toLowerCase()] === m[2].length ? { name: `${m[1].toUpperCase().replace("SHA", "SHA-")} digest`, kind: "Hash", why: "The prefix names the algorithm, as in Docker images and package lock files." } : null)],

  [/^[0-9a-v]{32}:\.[\w.-]+:[0-9a-f]*:\d+$/, () => ({ name: "DNSSEC NSEC3 hash", kind: "Network protocol", why: "Base32hex hash, zone, salt and iterations.", mode: modeInfo(8300) })],

  // Schemes hashcat does not list
  [/^\$(y|gy)\$j[./\w]+\$[./\w]+\$[./\w]{43}$/, (m) => ({ name: m[1] === "y" ? "yescrypt" : "gost-yescrypt", kind: "Password hash", why: "The default in current Debian, Ubuntu, Fedora and Kali. Crack or check it with John the Ripper (format crypt).", safety: "secure" })],
  [/^\$7\$[./\w]{11,}\$[./\w]{43}$/, () => ({ name: "scrypt crypt ($7$)", kind: "Password hash", why: "libxcrypt and libsodium scrypt string.", safety: "secure" })],
  [/^\$scrypt\$ln=\d+,r=\d+,p=\d+\$/, () => ({ name: "scrypt (PHC string)", kind: "Password hash", why: "The prefix names the scheme and its cost.", safety: "secure" })],
  [/^(scrypt:\d+:\d+:\d+|pbkdf2:sha\d+:\d+)\$\w+\$[0-9a-f]+$/, () => ({ name: "Werkzeug (Flask) password hash", kind: "Password hash", why: "method$salt$hash, as Python's Werkzeug writes it.", safety: "secure" })],
  [/^\*[0-9A-F]{40}$/i, () => ({ name: "MySQL 4.1 and 5 password", kind: "Password hash", why: "A star and SHA-1(SHA-1(password)). No salt.", safety: "broken" })],
  [/^\*?md5([0-9a-f]{32})$/i, () => ({ name: "PostgreSQL MD5 password", kind: "Password hash", why: "md5 and the MD5 of password plus username.", safety: "broken" })],
  [/^S:[0-9A-F]{60}(;.*)?$/i, () => ({ name: "Oracle 11g password (S:)", kind: "Password hash", why: "SHA-1 of the password and a 10-byte salt, which is stored at the end.", safety: "broken" })],
  [/^AQAAAA[EI][\w+/]{70,}={0,2}$/, () => ({ name: "ASP.NET Core Identity v3", kind: "Password hash", why: "Base64 that starts with byte 01 and the PBKDF2 settings.", safety: "secure" })],
  [/^AQIC[\w+/]{60,}={0,2}$/, () => ({ name: "AWS KMS ciphertext", kind: "Ciphertext", level: "likely", why: "Base64 that starts with the AWS KMS blob header." })],
];

/** Rules whose shape matches one hashcat mode. */
const NETNTLM: [RegExp, number, string][] = [
  [/^[^:]*::[^:]*:[0-9a-f]{16}:[0-9a-f]{32}:[0-9a-f]{20,}$/i, 5600, "user::domain:challenge:proof:blob, as Responder and ntlmrelayx capture it."],
  [/^[^:]*::[^:]*:[0-9a-f]{48}:[0-9a-f]{48}:[0-9a-f]{16}$/i, 5500, "user::domain:LM response:NT response:challenge."],
];

/** Checksums by number of hex digits. */
const SHORT: Record<number, string> = { 4: "CRC-16", 8: "CRC-32, Adler-32 or another 32-bit checksum", 16: "CRC-64, xxHash64 or FNV-64" };

const DIGEST_KIND = new Set(["Raw hash", "Salted hash", "HMAC", "Checksum"]);
const kindOf = (m: Mode) => (m.category === "Raw hash" ? "Hash" : DIGEST_KIND.has(m.category) || ["Cipher", "Key derivation"].includes(m.category) ? m.category : `${m.category}`);

/* ---------- Encodings ---------- */

const CODEC_TESTS: [string, RegExp][] = [
  ["url", /%[0-9a-f]{2}/i], ["html", /&(#\d+|#x[0-9a-f]+|[a-z]{2,6});/i], ["unicode", /\\u[0-9a-f]{4}|\\x[0-9a-f]{2}|\\u\{/i],
  ["binary", /^[01]{8}(\s*[01]{8})*$/], ["morse", /^(?=.*[.·•])(?=.*[\s/])[.\-–—·•_/|\s]{5,}$/], ["hex", /^(0x|\\x)?([0-9a-f]{2}[\s:,]?)+$/i],
  ["octal", /^([0-3][0-7]{2}\s+){2,}[0-3][0-7]{2}$/], ["decimal", /^(\d{1,3}[\s,;]+){2,}\d{1,3}$/], ["uu", /^begin \d{3} /], ["base32", /^(?=.{8,})[A-Z2-7]+={0,6}$/],
  ["base64", /^(?=.{4,})[A-Za-z0-9+/_\-\s]+={0,2}$/], ["ascii85", /^<~[\s\S]+~>$/], ["base58", /^(?=.{8,})[1-9A-HJ-NP-Za-km-z]+$/], ["qp", /=[0-9A-F]{2}/], ["base85", /^(?=.{10,})[!-~]+$/], ["z85", /^(?=.{10,})(.{5})+$/], ["base45", /^(?=.{9,})[0-9A-Z $%*+\-./:]+$/],
];
const printable = (s: string) => /^[\x20-\x7e\s\u00a0-\u024f\u2010-\u2030]+$/.test(s);
/** Weak alphabets match almost anything, so their output has to look like language. */
const STRICT = new Set(["base58", "base85", "z85", "base45", "base32", "base64"]);

const peel = (s: string) => {
  for (const [id, re] of CODEC_TESTS) {
    if (!re.test(s)) continue;
    try {
      const b = codec(id).decode(s), t = readable(b);
      if (!t || t === s || !printable(t) || (id === "hex" && s.length < 6)) continue;
      const padded = /=$/.test(s);
      if (STRICT.has(id) && !padded && !(t.length >= 5 && (/^[\x20-\x7e\s]+$/.test(t)) && (t.length > 11 || /^[\w\s.,!?'{}:/-]+$/.test(t)))) continue;
      if (["base58", "base85", "z85", "base45"].includes(id) && !/^[\w\s.,!?'"{}:;/()@-]+$/.test(t)) continue;
      return { name: codec(id).name, text: t };
    } catch { /* not this encoding */ }
  }
  return null;
};

const blob = (s: string): { b: Uint8Array; via: string } | null => {
  const t = s.replace(/\s/g, "");
  if (/^(0x)?([0-9a-f]{2}){8,}$/i.test(t)) return { b: unhex(t), via: "Hex" };
  if (/^[\w+/-]{16,}={0,2}$/.test(t) && t.replace(/=/g, "").length % 4 !== 1 && !(/^[a-z]+$/i.test(t) && t.length < 40)) {
    try { return { b: unb64(t), via: "Base64" }; } catch { return null; }
  }
  return null;
};

const xorCrack = (b: Uint8Array) => {
  let best = { key: 0, text: "", score: 0.15 };
  for (let k = 1; k < 256; k++) {
    const t = readable(b.map((x) => x ^ k));
    if (!t || !/^[\x20-\x7e\s]+$/.test(t)) continue;
    const score = englishness(t);
    if (wordScore(t) > 0.25 && score > best.score) best = { key: k, text: t, score };
  }
  return best.text ? best : null;
};

const DIGEST_BYTES: Record<number, string> = { 16: "MD5, MD4 or NTLM", 20: "SHA-1 or RIPEMD-160", 28: "SHA-224", 32: "SHA-256, SHA3-256 or BLAKE2s", 48: "SHA-384", 64: "SHA-512, SHA3-512 or BLAKE2b" };

const analyseBlob = (b: Uint8Array, via: string, hasModes: boolean): Finding[] => {
  const out: Finding[] = [], m = magic(b);
  if (m) return [{ name: m.name, kind: m.kind, level: "certain", why: `${via} data that starts with the bytes ${hex(b.slice(0, 4))}. ${m.note ?? ""}` }];
  if (via === "Base64" && DIGEST_BYTES[b.length] && !readable(b))
    out.push({ name: `Base64 digest: ${DIGEST_BYTES[b.length]}`, kind: "Hash", level: "likely", why: `Decodes to exactly ${b.length} bytes, the size of these hashes. In hex: ${hex(b)}` });
  const x = b.length >= 12 ? xorCrack(b) : null;
  if (x) out.push({ name: `XOR with the byte 0x${hex(new Uint8Array([x.key]))}`, kind: "Cipher", level: "likely", why: "Undoing it gives English text.", output: x.text, safety: "broken" });
  if (readable(b)) return out;
  const blocks = new Set<string>(), h = hex(b);
  let repeats = 0;
  if (b.length % 16 === 0) for (let i = 0; i < h.length; i += 32) { const k = h.slice(i, i + 32); if (blocks.has(k)) repeats++; blocks.add(k); }
  if (repeats) out.push({ name: "AES or another 128-bit block cipher in ECB mode", kind: "Ciphertext", level: "likely", why: `${repeats} of the ${b.length / 16} blocks repeat. ECB leaks equal blocks; chained modes do not.`, safety: "broken" });
  else if (b.length >= 16 && !(hasModes && via === "Hex") && entropy(b) > Math.min(6.5, Math.log2(b.length) * 0.88))
    out.push(b.length % 16 === 0
      ? { name: "Block cipher output, probably AES-CBC or AES-ECB", kind: "Ciphertext", level: "possible", why: `${b.length} random-looking bytes, a whole number of 16-byte blocks. DES and Blowfish use 8-byte blocks and fit too.` }
      : b.length % 8 === 0
        ? { name: "64-bit block cipher output: DES, 3DES or Blowfish", kind: "Ciphertext", level: "possible", why: `${b.length} random-looking bytes, a whole number of 8-byte blocks but not of 16.` }
        : { name: "Stream or AEAD cipher output: AES-GCM, AES-CTR, ChaCha20 or RC4", kind: "Ciphertext", level: "possible", why: `${b.length} random-looking bytes that fill no whole block, so no padding was used.` });
  return out;
};

const analyseText = (s: string): Finding[] => {
  const n = s.replace(/[^a-z]/gi, "").length;
  if (/^[1-5]{2}([\s/]+[1-5]{2}){3,}$/.test(s)) return [{ name: "Polybius square", kind: "Classical cipher", level: "likely", why: "Pairs of digits from 1 to 5: row and column in a letter square." }];
  if (/^[ab]{5}(\s*[ab]{5})+$/i.test(s)) return [{ name: "Bacon cipher", kind: "Classical cipher", level: "likely", why: "Groups of five A and B letters." }];
  if (n < 6 || n / s.replace(/\s/g, "").length < 0.7 || /[$=]/.test(s)) return [];
  if (wordScore(s) > 0.35) return [{ name: "Plain English text", kind: "Text", level: "likely", why: "Common English words are readable as they are." }];
  const seed = s.replace(/:\S*$/, "").trim(), words = seed.split(/\s+/).length;
  if ([12, 15, 18, 21, 24].includes(words) && /^([a-z]{3,8}\s+)+[a-z]{3,8}$/.test(seed)) return [{ name: `Wallet recovery phrase (${words} words, BIP39)`, kind: "Secret", level: "possible", why: "The number and length of the words fit. Anyone with a real one can take the funds." }];
  const out: Finding[] = [], c = crackCaesar(s)[0], need = n < 15 ? 0.45 : 0.25;
  if (c.shift && wordScore(c.text) > need)
    out.push({ name: c.shift === 13 ? "ROT13" : `Caesar cipher, shift ${c.shift}`, kind: "Classical cipher", level: "likely", why: "Shifting every letter back gives English words.", output: c.text, safety: "broken" });
  const a = atbash(s);
  if (!out.length && wordScore(a) > need) out.push({ name: "Atbash", kind: "Classical cipher", level: "likely", why: "Mirroring the alphabet gives English words.", output: a, safety: "broken" });
  if (out.length || n < 40) return out;
  const ic = coincidence(s), v = ic < 0.062 ? crackVigenere(s) : null;
  if (v && wordScore(v.text) > 0.25) return [{ name: `Vigenère cipher, key ${v.key}`, kind: "Classical cipher", level: "likely", why: `Every ${v.key.length}th letter follows English frequencies.`, output: v.text, safety: "broken" }];
  const stat = `Index of coincidence ${ic.toFixed(3)} (English is about 0.067, random is 0.038).`;
  if (ic > 0.058) return [chi2(s) < 0.35
    ? { name: "Transposition cipher, such as rail fence or columnar", kind: "Classical cipher", level: "possible", why: `The letters have normal English frequencies but the order is scrambled. ${stat}` }
    : { name: "Substitution alphabet", kind: "Classical cipher", level: "possible", why: `One fixed alphabet with letters swapped. ${stat}` }];
  return [{ name: "Polyalphabetic cipher, such as Vigenère, Playfair or Enigma", kind: "Classical cipher", level: "possible", why: `The letter frequencies are flattened. ${stat}` }];
};

/* ---------- Putting it together ---------- */

const charset = (s: string) =>
  /^\d+$/.test(s) ? "Digits" : /^[0-9a-f]+$/.test(s) ? "Hex, lowercase" : /^[0-9A-F]+$/.test(s) ? "Hex, uppercase" : /^[0-9a-f]+$/i.test(s) ? "Hex, mixed case" : /^[A-Z2-7]+=*$/.test(s) ? "Base32 letters" : /^[A-Za-z]+$/.test(s) ? "Letters"
    : /^[A-Za-z0-9]+$/.test(s) ? "Letters and digits" : /^[\w-]+$/.test(s) ? "Base64 URL-safe" : /^[A-Za-z0-9+/]+=*$/.test(s) ? "Base64" : /^[\x20-\x7e\s]+$/.test(s) ? "Printable ASCII" : "Unicode text";

const ORDER: Record<Level, number> = { certain: 0, likely: 1, possible: 2 };

export const identify = (raw: string): Report => {
  const input = raw.trim();
  const report: Report = { input, findings: [], others: [], parts: [], layers: [], facts: { length: input.length, charset: input ? charset(input) : "", entropy: entropy(input.split("").map((c) => c.charCodeAt(0))) } };
  if (!input) return report;
  const f = report.findings;
  let s = input, user = "", tail = "";

  // user:hash lines from shadow, htpasswd and similar files
  const wrapped = input.match(/^([^\s:$]{1,64}):((?:[$_{!*][^:\s]+|(?!\.)[./A-Za-z0-9]{13}(?=:)))((?::[^:\s]*)*)$/);
  if (wrapped && !input.startsWith("$") && !/^\{/.test(input)) [, user, s, tail] = wrapped;
  report.parts = [...(user ? [p(user, "param", "User"), sep(":")] : []), ...anatomy(s), ...(tail ? [p(tail, "sep")] : [])];

  const empty = EMPTY[s.toLowerCase().replace(/^\*/, "")];
  if (empty) f.push({ name: `${empty} of an empty input`, kind: "Hash", level: "certain", why: "A well-known value: this is what you get when nothing, or a blank password, is hashed.", safety: "broken" });

  const dump = s.match(/^[^:]*:\d+:([0-9a-f]{32}):([0-9a-f]{32}):/i);
  if (dump) {
    const noLm = dump[1].toLowerCase().startsWith("aad3b435b51404ee"), blank = dump[2].toLowerCase() === "31d6cfe0d16ae931b73c59d7e0c089c0";
    f.push({ name: "Windows account dump (pwdump)", kind: "Password hash", level: "certain", why: `user:RID:LM:NTLM, as secretsdump and mimikatz write it. ${blank ? "The password is blank. " : ""}${noLm ? "The LM half is empty, which is normal since Windows Vista." : "A real LM hash is stored, which is very weak."} Use the last field as NTLM.`, safety: "broken", mode: modeInfo(1000) });
  }
  for (const [re, mode, why] of NETNTLM) if (re.test(s)) f.push({ name: mode === 5600 ? "NetNTLMv2" : "NetNTLMv1", kind: "Network protocol", level: "certain", why, mode: modeInfo(mode), safety: mode === 5600 ? "weak" : "broken" });

  let ruled = false;
  for (const [re, make] of RULES) {
    const m = s.match(re), hit = m && make(m);
    if (!hit) continue;
    ruled = true;
    f.push({ level: "certain", ...hit });
    break;
  }

  const c7 = s.match(/^(0\d|1[0-5])([0-9A-F]{2}){1,40}$/i);
  if (c7 && s.length >= 6 && s.length !== 32 && s.length !== 40) {
    const key = "dsfd;kfoA,.iyewrkldJKDHSUBsgvca69834ncxv9873254k;fg87", seed = +c7[1];
    const t = latin1(unhex(s.slice(2)).map((x, i) => x ^ key.charCodeAt((seed + i) % 53)));
    if (/^[\x21-\x7e]+$/.test(t)) f.push({ name: "Cisco type 7 password", kind: "Password hash", level: s.length >= 10 ? "likely" : "possible", why: "Two digits then hex, and it decodes to printable text. Type 7 is only a fixed XOR.", output: t, safety: "broken" });
  }

  const matches = dump || (/\s/.test(s) && !/^(\$\w+\$|\{x-|S:")/.test(s)) ? [] : matchModes(s), exact = matches.some((m) => m.exact);
  const shaped = !ruled || exact || /^\*|^0x|^sha/i.test(s) ? matches : [];
  if (exact && shaped.length) {
    if (!ruled) shaped.slice(0, 4).forEach((m, i) => f.push({ name: m.mode.name, kind: kindOf(m.mode), level: i === 0 && (shaped.length === 1 || s.startsWith("$2")) ? "certain" : i === 0 ? "likely" : "possible", why: i === 0 ? "The prefix and field layout belong to this format." : "Shares the same prefix. The parameters fit slightly less well.", mode: m.mode, safety: m.mode.safety }));
    else f[f.length - 1].mode ??= shaped[0].mode;
    report.others = shaped.slice(4).map((m) => m.mode);
  } else if (shaped.length && !empty) {
    const len = s.split(":")[0].length, salted = s.includes(":"), isHex = /^[0-9a-f]+(:|$)/i.test(s), upper = /[A-F]/.test(s) && !/[a-f]/.test(s.split(":")[0]);
    if (isHex) {
      const list = shaped.map((m) => m.mode);
      if (upper && len === 32 && !salted) list.sort((a, b) => +(b.mode === 1000) - +(a.mode === 1000));
      list.slice(0, 6).forEach((m, i) => f.push({
        name: m.name, kind: kindOf(m), level: i < (salted || len < 32 ? 1 : 2) && isPopular(m.mode) ? "likely" : "possible", mode: m, safety: m.safety,
        why: salted ? `${len} hex digits is ${len * 4} bits, followed by a salt.` : i === 0 && upper && len === 32 ? "32 uppercase hex digits. Windows tools usually print NTLM this way." : `${len} hex digits is exactly ${len * 4} bits, this algorithm's output size.`,
      }));
      report.others = list.slice(6);
    } else {
      shaped.slice(0, 4).forEach((m) => f.push({ name: m.mode.name, kind: kindOf(m.mode), level: "possible", why: `Same length and character set (${s.length} characters).`, mode: m.mode, safety: m.mode.safety }));
      report.others = shaped.slice(4).map((m) => m.mode);
    }
  }
  const sum = SHORT[s.replace(/^0x/i, "").length];
  if (sum && /^(0x)?[0-9a-f]+$/i.test(s) && /[a-f]/i.test(s) && !f.some((x) => x.output))
    f.unshift({ name: sum, kind: "Checksum", level: s.length === 16 ? "possible" : "likely", why: "The length fits these checksums. They catch accidents, not attackers.", safety: "checksum" });
  if (/^[0-9a-f]{24}$/i.test(s)) {
    const t = parseInt(s.slice(0, 8), 16) * 1000;
    if (t > 1.2e12 && t < Date.now() + 864e5) f.push({ name: "MongoDB ObjectId", kind: "Identifier", level: "likely", why: `The first 4 bytes are a time: ${new Date(t).toISOString().slice(0, 10)}.` });
  }

  if (!ruled && !exact && !dump) {
    let cur = input;
    for (let i = 0; i < 6; i++) {
      const next = peel(cur);
      if (!next) break;
      report.layers.push(next);
      cur = next.text;
    }
    if (report.layers.length) {
      const names = report.layers.map((l) => l.name).join(", then ");
      f.unshift({ name: names, kind: "Encoding", level: "certain", why: "It decodes to readable text. Encoding is not encryption: no key is needed.", output: cur });
      const inner = cur !== input && cur.length > 8 ? identify(cur) : null, best = inner?.findings.find((x) => x.level !== "possible" && x.kind !== "Text");
      if (best) f.push({ ...best, name: `Inside: ${best.name}` });
      // A readable decoding outweighs a digest that merely has the right length.
      for (const x of f) if (x.mode && x.level === "likely") x.level = "possible";
    } else {
      const d = blob(s);
      if (d) {
        report.facts.bytes = d.b.length;
        const found = analyseBlob(d.b, d.via, shaped.length > 0);
        if (found.some((x) => x.level !== "possible")) for (const x of f) if (x.mode && x.level === "possible" && d.via === "Base64") x.why += " Less likely than a plain digest.";
        f.push(...found);
      }
      if (!f.some((x) => x.level !== "possible")) f.push(...analyseText(input));
    }
  }
  f.sort((a, b) => ORDER[a.level] - ORDER[b.level]);
  return report;
};

