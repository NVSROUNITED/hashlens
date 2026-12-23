/** Password hash formats: create them, and check a password against one. */
import { argon2d, argon2i, argon2id } from "@noble/hashes/argon2.js";
import { pbkdf2 } from "@noble/hashes/pbkdf2.js";
import { scrypt } from "@noble/hashes/scrypt.js";
import { md5, sha1 } from "@noble/hashes/legacy.js";
import { sha256, sha512 } from "@noble/hashes/sha2.js";
import bcrypt from "bcryptjs";
import { b64, concat, equal, fromLatin1, hex, latin1, random, unb64, unhex, utf16le, utf8 } from "./bytes";
import { desEncrypt } from "./des";
import { digest, hmac } from "./digest";
import type { FormatId } from "./formats";

const I64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const randomSalt = (n: number) => Array.from(random(n), (x) => I64[x & 63]).join("");
const to64 = (v: number, n: number) => {
  let s = "";
  while (n--) (s += I64[v & 63]), (v >>>= 6);
  return s;
};
const upper = (b: Uint8Array) => hex(b).toUpperCase();
const nopad = (b: Uint8Array) => b64(b).replace(/=+$/, "");
/** passlib's "adapted" Base64: no padding, "." in place of "+". */
const ab64 = (b: Uint8Array) => nopad(b).replace(/\+/g, ".");
const unab64 = (s: string) => unb64(s.replace(/\./g, "+"));

export const ntlm = (pw: string) => digest("md4", utf16le(pw));
export const lm = (pw: string) => {
  const p = new Uint8Array(14);
  p.set(fromLatin1(pw.toUpperCase()).slice(0, 14));
  const half = (h: Uint8Array) => {
    const all = h.reduce((v, x) => (v << 8n) | BigInt(x), 0n);
    const key = Uint8Array.from({ length: 8 }, (_, i) => Number((all >> BigInt(49 - 7 * i)) & 127n) << 1);
    return desEncrypt(key, utf8("KGS!@#$%"));
  };
  return concat(half(p.slice(0, 7)), half(p.slice(7)));
};

const descrypt = (pw: string, salt: string) => {
  const p = utf8(pw), key = Uint8Array.from({ length: 8 }, (_, i) => ((p[i] ?? 0) << 1) & 255);
  const s = I64.indexOf(salt[0]) | (I64.indexOf(salt[1]) << 6);
  const d = desEncrypt(key, new Uint8Array(8), s, 25);
  const b = Array.from(d, (x) => x.toString(2).padStart(8, "0")).join("") + "00";
  return salt.slice(0, 2) + b.match(/.{6}/g)!.map((x) => I64[parseInt(x, 2)]).join("");
};

const md5crypt = (pw: string, salt: string, magic: string) => {
  const p = utf8(pw), s = utf8(salt.slice(0, 8));
  const b = md5(concat(p, s, p));
  const parts: Uint8Array[] = [p, utf8(magic), s];
  for (let i = p.length; i > 0; i -= 16) parts.push(b.slice(0, Math.min(16, i)));
  for (let i = p.length; i; i >>= 1) parts.push(i & 1 ? new Uint8Array(1) : p.slice(0, 1));
  let d = md5(concat(...parts));
  for (let i = 0; i < 1000; i++) {
    const x: Uint8Array[] = [i & 1 ? p : d];
    if (i % 3) x.push(s);
    if (i % 7) x.push(p);
    x.push(i & 1 ? d : p);
    d = md5(concat(...x));
  }
  const o = [[0, 6, 12], [1, 7, 13], [2, 8, 14], [3, 9, 15], [4, 10, 5]].map(([x, y, z]) => to64((d[x] << 16) | (d[y] << 8) | d[z], 4)).join("");
  return `${magic}${salt.slice(0, 8)}$${o}${to64(d[11], 2)}`;
};

const shacrypt = (pw: string, salt: string, rounds: number, is512: boolean, explicit = rounds !== 5000) => {
  const H = is512 ? sha512 : sha256, n = is512 ? 64 : 32;
  salt = salt.slice(0, 16);
  rounds = Math.min(999999999, Math.max(1000, rounds));
  const p = utf8(pw), s = utf8(salt);
  const stretch = (d: Uint8Array, len: number) => Uint8Array.from({ length: len }, (_, i) => d[i % n]);
  const b = H(concat(p, s, p));
  const parts: Uint8Array[] = [p, s, stretch(b, p.length)];
  for (let i = p.length; i; i >>= 1) parts.push(i & 1 ? b : p);
  let a = H(concat(...parts));
  const P = stretch(H(concat(...Array<Uint8Array>(p.length).fill(p))), p.length);
  const S = stretch(H(concat(...Array<Uint8Array>(16 + a[0]).fill(s))), s.length);
  for (let i = 0; i < rounds; i++) {
    const x: Uint8Array[] = [i & 1 ? P : a];
    if (i % 3) x.push(S);
    if (i % 7) x.push(P);
    x.push(i & 1 ? a : P);
    a = H(concat(...x));
  }
  let out = "";
  if (is512) {
    let [x, y, z] = [0, 21, 42];
    for (let i = 0; i < 21; i++) (out += to64((a[x] << 16) | (a[y] << 8) | a[z], 4)), ([x, y, z] = [y + 1, z + 1, x + 1]);
    out += to64(a[63], 2);
  } else {
    let [x, y, z] = [0, 10, 20];
    for (let i = 0; i < 10; i++) (out += to64((a[x] << 16) | (a[y] << 8) | a[z], 4)), ([x, y, z] = [z + 1, x + 1, y + 1]);
    out += to64((a[31] << 8) | a[30], 3);
  }
  return `$${is512 ? 6 : 5}$${explicit ? `rounds=${rounds}$` : ""}${salt}$${out}`;
};

const phpassEncode = (d: Uint8Array, chars: number) => {
  let s = "";
  for (let i = 0; i < d.length; i += 3) s += to64(d[i] | ((d[i + 1] ?? 0) << 8) | ((d[i + 2] ?? 0) << 16), Math.min(4, Math.ceil((8 * (d.length - i)) / 6)));
  return s.slice(0, chars);
};
const phpass = (pw: string, salt: string, log2: number, magic: string) => {
  const H = magic === "$S$" ? sha512 : md5, p = utf8(pw);
  let d = H(concat(utf8(salt), p));
  for (let i = 0; i < 2 ** log2; i++) d = H(concat(d, p));
  return magic + I64[log2] + salt + phpassEncode(d, magic === "$S$" ? 43 : 99);
};

const mysql323 = (pw: string) => {
  let a = 1345345333n, add = 7n, b = 0x12345671n;
  const m = 0xffffffffn;
  for (const c of utf8(pw)) {
    if (c === 32 || c === 9) continue;
    a ^= (((a & 63n) + add) * BigInt(c) + (a << 8n)) & m;
    b = (b + (((b << 8n) & m) ^ a)) & m;
    add += BigInt(c);
  }
  return [a, b].map((x) => (x & 0x7fffffffn).toString(16).padStart(8, "0")).join("");
};

const dcc = (pw: string, user: string) => digest("md4", concat(ntlm(pw), utf16le(user.toLowerCase())));
const dcc2 = (pw: string, user: string, c: number) => pbkdf2(sha1, dcc(pw, user), utf16le(user.toLowerCase()), { c, dkLen: 16 });
const mssql = (pw: string, salt: Uint8Array, v: 1 | 2) => `0x0${v}00${upper(salt)}${upper(digest(v === 1 ? "sha1" : "sha512", concat(utf16le(pw), salt)))}`;
const scram = (pw: string, salt: Uint8Array, c: number) => {
  const k = pbkdf2(sha256, pw.normalize("NFKC"), salt, { c, dkLen: 32 });
  return `SCRAM-SHA-256$${c}:${b64(salt)}$${b64(sha256(hmac("sha256", k, utf8("Client Key"))))}:${b64(hmac("sha256", k, utf8("Server Key")))}`;
};

const CISCO7 = "dsfd;kfoA,.iyewrkldJKDHSUBsgvca69834ncxv9873254k;fg87";
export const cisco7 = (pw: string, seed: number) =>
  String(seed).padStart(2, "0") + upper(utf8(pw).map((c, i) => c ^ CISCO7.charCodeAt((seed + i) % 53)));
export const uncisco7 = (h: string) => latin1(unhex(h.slice(2)).map((c, i) => c ^ CISCO7.charCodeAt((parseInt(h.slice(0, 2), 10) + i) % 53)));
const ciscoB64 = (b: Uint8Array) => {
  const std = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  return nopad(b).replace(/./g, (c) => I64[std.indexOf(c)]);
};

const wpKey = (pw: string) => b64(hmac("sha384", utf8("wp-sha384"), utf8(pw.trim())));
const argon = (pw: string, salt: Uint8Array, type: string, t: number, m: number, p: number, dkLen = 32) => {
  const f = { d: argon2d, i: argon2i, id: argon2id }[type]!;
  return `$argon2${type}$v=19$m=${m},t=${t},p=${p}$${nopad(salt)}$${nopad(f(utf8(pw), salt, { t, m, p, dkLen }))}`;
};
const ldapTail = (h: string) => unb64(h.slice(h.indexOf("}") + 1));

export interface Options {
  user?: string;
  salt?: string;
  cost?: number;
  memory?: number;
}
interface Format {
  make(pw: string, o: Options): string;
  /** Returns undefined when `hash` is not this format. */
  check(pw: string, hash: string, o: Options): boolean | undefined;
}

const ci = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();
const re = (r: RegExp, f: (m: RegExpMatchArray, pw: string, o: Options) => string | boolean): Format["check"] => (pw, h, o) => {
  const m = h.match(r);
  if (!m) return undefined;
  const v = f(m, pw, o);
  return typeof v === "boolean" ? v : v === h;
};
const salted = (id: string, tag: string, n: number, always: boolean): Format => ({
  make: (pw, o) => {
    const s = always ? (o.salt ? utf8(o.salt) : random(8)) : new Uint8Array();
    return `${tag}${b64(concat(digest(id, concat(utf8(pw), s)), s))}`;
  },
  check: (pw, h) => {
    if (!h.toUpperCase().startsWith(tag)) return undefined;
    const raw = ldapTail(h);
    return equal(raw.slice(0, n), digest(id, concat(utf8(pw), raw.slice(n))));
  },
});
const byteSalt = (o: Options, n: number) => (o.salt ? utf8(o.salt) : random(n));

export const FORMATS: Record<FormatId, Format> = {
  ntlm: { make: (pw) => upper(ntlm(pw)), check: re(/^[0-9a-f]{32}$/i, (m, pw) => ci(m[0], hex(ntlm(pw)))) },
  lm: { make: (pw) => upper(lm(pw)), check: re(/^[0-9a-f]{32}$/i, (m, pw) => ci(m[0], hex(lm(pw)))) },
  pwdump: {
    make: (pw, o) => `${o.user || "user"}:1000:${upper(lm(pw))}:${upper(ntlm(pw))}:::`,
    check: re(/^[^:]*:\d+:[0-9a-f]{32}:([0-9a-f]{32}):/i, (m, pw) => ci(m[1], hex(ntlm(pw)))),
  },
  dcc: { make: (pw, o) => `${hex(dcc(pw, o.user ?? ""))}:${(o.user ?? "").toLowerCase()}`, check: re(/^([0-9a-f]{32}):(.+)$/i, (m, pw) => ci(m[1], hex(dcc(pw, m[2])))) },
  dcc2: {
    make: (pw, o) => `$DCC2$${o.cost ?? 10240}#${o.user ?? ""}#${hex(dcc2(pw, o.user ?? "", o.cost ?? 10240))}`,
    check: re(/^\$DCC2\$(\d+)#(.*)#([0-9a-f]{32})$/i, (m, pw) => ci(m[3], hex(dcc2(pw, m[2], +m[1])))),
  },
  bcrypt: {
    make: (pw, o) => bcrypt.hashSync(pw, bcrypt.genSaltSync(o.cost ?? 10)),
    check: re(/^\$2[abxy]\$\d\d\$[./A-Za-z0-9]{53}$/, (m, pw) => bcrypt.compareSync(pw, m[0].replace(/^\$2[xy]/, "$2b"))),
  },
  argon2id: {
    make: (pw, o) => argon(pw, byteSalt(o, 16), "id", o.cost ?? 2, o.memory ?? 19456, 1),
    check: re(/^\$argon2(id|i|d)\$v=19\$m=(\d+),t=(\d+),p=(\d+)\$([^$]+)\$([^$]+)$/, (m, pw) => argon(pw, unb64(m[5]), m[1], +m[3], +m[2], +m[4], unb64(m[6]).length)),
  },
  scrypt: {
    make: (pw, o) => {
      const s = byteSalt(o, 16), ln = o.cost ?? 14;
      return `$scrypt$ln=${ln},r=8,p=1$${nopad(s)}$${nopad(scrypt(utf8(pw), s, { N: 2 ** ln, r: 8, p: 1, dkLen: 32 }))}`;
    },
    check: re(/^\$scrypt\$ln=(\d+),r=(\d+),p=(\d+)\$([^$]+)\$([^$]+)$/, (m, pw) => {
      const want = unb64(m[5]);
      return equal(want, scrypt(utf8(pw), unb64(m[4]), { N: 2 ** +m[1], r: +m[2], p: +m[3], dkLen: want.length }));
    }),
  },
  sha512crypt: {
    make: (pw, o) => shacrypt(pw, o.salt || randomSalt(16), o.cost ?? 5000, true),
    check: re(/^\$6\$(?:rounds=(\d+)\$)?([^$]*)\$[./A-Za-z0-9]{86}$/, (m, pw) => shacrypt(pw, m[2], +(m[1] ?? 5000), true, !!m[1])),
  },
  sha256crypt: {
    make: (pw, o) => shacrypt(pw, o.salt || randomSalt(16), o.cost ?? 5000, false),
    check: re(/^\$5\$(?:rounds=(\d+)\$)?([^$]*)\$[./A-Za-z0-9]{43}$/, (m, pw) => shacrypt(pw, m[2], +(m[1] ?? 5000), false, !!m[1])),
  },
  md5crypt: { make: (pw, o) => md5crypt(pw, o.salt || randomSalt(8), "$1$"), check: re(/^\$1\$([^$]*)\$[./A-Za-z0-9]{22}$/, (m, pw) => md5crypt(pw, m[1], "$1$")) },
  apr1: { make: (pw, o) => md5crypt(pw, o.salt || randomSalt(8), "$apr1$"), check: re(/^\$apr1\$([^$]*)\$[./A-Za-z0-9]{22}$/, (m, pw) => md5crypt(pw, m[1], "$apr1$")) },
  descrypt: { make: (pw, o) => descrypt(pw, ((o.salt ?? "").replace(/[^./A-Za-z0-9]/g, "") + randomSalt(2)).slice(0, 2)), check: re(/^[./A-Za-z0-9]{13}$/, (m, pw) => descrypt(pw, m[0].slice(0, 2))) },
  phpass: {
    make: (pw, o) => phpass(pw, randomSalt(8), o.cost ?? 13, "$P$"),
    check: re(/^(\$[PH]\$)(.)(.{8})[./A-Za-z0-9]{22}$/, (m, pw) => phpass(pw, m[3], I64.indexOf(m[2]), m[1])),
  },
  drupal7: { make: (pw, o) => phpass(pw, randomSalt(8), o.cost ?? 15, "$S$"), check: re(/^\$S\$(.)(.{8})[./A-Za-z0-9]{43}$/, (m, pw) => phpass(pw, m[2], I64.indexOf(m[1]), "$S$")) },
  wordpress: {
    make: (pw, o) => "$wp" + bcrypt.hashSync(wpKey(pw), bcrypt.genSaltSync(o.cost ?? 10)).replace(/^\$2b/, "$2y"),
    check: re(/^\$wp(\$2[aby]\$\d\d\$[./A-Za-z0-9]{53})$/, (m, pw) => bcrypt.compareSync(wpKey(pw), m[1].replace(/^\$2y/, "$2b"))),
  },
  django: {
    make: (pw, o) => {
      const s = (o.salt || randomSalt(22)).replace(/[./$]/g, "x"), c = o.cost ?? 600000;
      return `pbkdf2_sha256$${c}$${s}$${b64(pbkdf2(sha256, pw, s, { c, dkLen: 32 }))}`;
    },
    check: re(/^pbkdf2_sha256\$(\d+)\$([^$]+)\$(.{44})$/, (m, pw) => m[3] === b64(pbkdf2(sha256, pw, m[2], { c: +m[1], dkLen: 32 }))),
  },
  pbkdf2: {
    make: (pw, o) => {
      const s = byteSalt(o, 16), c = o.cost ?? 210000;
      return `$pbkdf2-sha512$${c}$${ab64(s)}$${ab64(pbkdf2(sha512, pw, s, { c, dkLen: 64 }))}`;
    },
    check: re(/^\$pbkdf2(-sha256|-sha512)?\$(\d+)\$([^$]*)\$([^$]+)$/, (m, pw) => {
      const h = { "-sha256": sha256, "-sha512": sha512 }[m[1]] ?? sha1, want = unab64(m[4]);
      return equal(want, pbkdf2(h, pw, unab64(m[3]), { c: +m[2], dkLen: want.length }));
    }),
  },
  grub2: {
    make: (pw, o) => {
      const s = byteSalt(o, 64), c = o.cost ?? 10000;
      return `grub.pbkdf2.sha512.${c}.${upper(s)}.${upper(pbkdf2(sha512, pw, s, { c, dkLen: 64 }))}`;
    },
    check: re(/^grub\.pbkdf2\.sha512\.(\d+)\.([0-9a-f]+)\.([0-9a-f]{128})$/i, (m, pw) => ci(m[3], hex(pbkdf2(sha512, pw, unhex(m[2]), { c: +m[1], dkLen: 64 })))),
  },
  mysql41: { make: (pw) => "*" + upper(sha1(sha1(utf8(pw)))), check: re(/^\*([0-9a-f]{40})$/i, (m, pw) => ci(m[1], hex(sha1(sha1(utf8(pw)))))) },
  mysql323: { make: mysql323, check: re(/^[0-9a-f]{16}$/i, (m, pw) => ci(m[0], mysql323(pw))) },
  postgres: { make: (pw, o) => "md5" + hex(md5(utf8(pw + (o.user ?? "")))), check: re(/^md5([0-9a-f]{32})$/i, (m, pw, o) => ci(m[1], hex(md5(utf8(pw + (o.user ?? "")))))) },
  scram: {
    make: (pw, o) => scram(pw, byteSalt(o, 16), o.cost ?? 4096),
    check: re(/^SCRAM-SHA-256\$(\d+):([^$]+)\$[^:]+:.+$/, (m, pw) => scram(pw, unb64(m[2]), +m[1])),
  },
  mssql2005: { make: (pw) => mssql(pw, random(4), 1), check: re(/^0x0100([0-9a-f]{8})[0-9a-f]{40}$/i, (m, pw) => ci(m[0], mssql(pw, unhex(m[1]), 1))) },
  mssql2012: { make: (pw) => mssql(pw, random(4), 2), check: re(/^0x0200([0-9a-f]{8})[0-9a-f]{128}$/i, (m, pw) => ci(m[0], mssql(pw, unhex(m[1]), 2))) },
  oracle11: {
    make: (pw) => { const s = random(10); return `S:${upper(sha1(concat(utf8(pw), s)))}${upper(s)}`; },
    check: re(/^S:([0-9a-f]{40})([0-9a-f]{20})$/i, (m, pw) => ci(m[1], hex(sha1(concat(utf8(pw), unhex(m[2])))))),
  },
  ldap_md5: salted("md5", "{MD5}", 16, false),
  ldap_smd5: salted("md5", "{SMD5}", 16, true),
  ldap_sha: salted("sha1", "{SHA}", 20, false),
  ldap_ssha: salted("sha1", "{SSHA}", 20, true),
  ldap_ssha256: salted("sha256", "{SSHA256}", 32, true),
  ldap_ssha512: salted("sha512", "{SSHA512}", 64, true),
  cisco4: { make: (pw) => ciscoB64(sha256(utf8(pw))), check: re(/^[./A-Za-z0-9]{43}$/, (m, pw) => ciscoB64(sha256(utf8(pw)))) },
  cisco7: { make: (pw) => cisco7(pw, random(1)[0] % 16), check: re(/^(\d\d)([0-9a-f]{2})+$/i, (m, pw) => ci(m[0], cisco7(pw, +m[1]))) },
  cisco8: {
    make: (pw, o) => { const s = o.salt || randomSalt(14); return `$8$${s}$${ciscoB64(pbkdf2(sha256, pw, s, { c: 20000, dkLen: 32 }))}`; },
    check: re(/^\$8\$([^$]+)\$(.{43})$/, (m, pw) => m[2] === ciscoB64(pbkdf2(sha256, pw, m[1], { c: 20000, dkLen: 32 }))),
  },
  cisco9: {
    make: (pw, o) => { const s = o.salt || randomSalt(14); return `$9$${s}$${ciscoB64(scrypt(pw, s, { N: 16384, r: 1, p: 1, dkLen: 32 }))}`; },
    check: re(/^\$9\$([^$]+)\$(.{43})$/, (m, pw) => m[2] === ciscoB64(scrypt(pw, m[1], { N: 16384, r: 1, p: 1, dkLen: 32 }))),
  },
};

export const makeAll = (pw: string, o: Options, ids: FormatId[]) => ids.map((id) => {
  try {
    return { id, value: FORMATS[id].make(pw, o) };
  } catch (e) {
    return { id, error: (e as Error).message };
  }
});

const RAW = ["md5", "sha1", "sha256", "sha512", "sha224", "sha384", "md4", "ntlm", "ripemd160", "whirlpool", "sha3_256", "sha3_512", "sha3_224", "sha3_384", "keccak_256", "blake2b512", "blake2s256"];

/** Which algorithm turns `pw` into `hash`? Tries every known format, then every raw digest with common salt orders and nestings. */
export const confirm = (pw: string, hash: string, o: Options, algos: { id: string; name: string; bits: number; block: number }[]): string[] => {
  hash = hash.trim();
  const found: string[] = [];
  for (const [id, f] of Object.entries(FORMATS)) {
    try {
      if (f.check(pw, hash, o)) found.push(`format:${id}`);
    } catch { /* malformed for this format */ }
  }
  const m = hash.match(/^\*?(?:0x)?((?:[0-9a-f]{2})+)(?::(.*))?$/i);
  if (!m) return found;
  const want = m[1].toLowerCase(), salt = m[2] ?? o.salt ?? "", size = want.length * 4;
  const hit = (d: Uint8Array) => hex(d) === want;
  const inputs: [string, Uint8Array][] = [["$pass", utf8(pw)], ["utf16le($pass)", utf16le(pw)]];
  const salts: [string, Uint8Array][] = salt ? [["$salt", utf8(salt)]] : [];
  if (salt && /^([0-9a-f]{2})+$/i.test(salt)) salts.push(["hex_decode($salt)", unhex(salt)]);
  for (const a of algos) {
    if (a.bits !== size) continue;
    for (const [pn, p] of inputs) {
      if (a.id === "ntlm" && pn !== "$pass") continue;
      if (hit(digest(a.id, p))) found.push(pn === "$pass" ? a.name : `${a.name} of ${pn}`);
      if (a.id === "ntlm") continue;
      for (const [sn, s] of salts) {
        if (hit(digest(a.id, concat(p, s)))) found.push(`${a.name}(${pn}.${sn})`);
        if (hit(digest(a.id, concat(s, p)))) found.push(`${a.name}(${sn}.${pn})`);
        if (hit(digest(a.id, concat(s, p, s)))) found.push(`${a.name}(${sn}.${pn}.${sn})`);
        if (a.block && hit(hmac(a.id, p, s))) found.push(`HMAC-${a.name} (key = ${pn})`);
        if (a.block && hit(hmac(a.id, s, p))) found.push(`HMAC-${a.name} (key = ${sn})`);
      }
    }
    if (!RAW.includes(a.id)) continue;
    for (const inner of RAW) {
      const d = digest(inner, utf8(pw)), h = hex(d), name = algos.find((x) => x.id === inner)?.name ?? inner;
      if (hit(digest(a.id, h))) found.push(`${a.name}(${name}($pass))`);
      if (hit(digest(a.id, h.toUpperCase()))) found.push(`${a.name}(upper(${name}($pass)))`);
      if (hit(digest(a.id, d))) found.push(`${a.name}(${name}($pass) as bytes)`);
      for (const [sn, s] of salts) {
        if (hit(digest(a.id, concat(utf8(h), s)))) found.push(`${a.name}(${name}($pass).${sn})`);
        if (hit(digest(a.id, concat(s, utf8(h))))) found.push(`${a.name}(${sn}.${name}($pass))`);
        if (hit(digest(a.id, concat(utf8(hex(digest(inner, s))), utf8(h))))) found.push(`${a.name}(${name}($salt).${name}($pass))`);
      }
    }
  }
  return [...new Set(found)];
};
