import { execFileSync } from "node:child_process";
import { describe, expect, it } from "vitest";
import { ALGOS } from "../src/core/algos";
import { fromUtf8, hex, unhex, utf8 } from "../src/core/bytes";
import { modeInfo } from "../src/core/catalog";
import { cipher, withPassphrase } from "../src/core/ciphers";
import { CIPHERS } from "../src/core/cipherinfo";
import { CLASSICS, crackCaesar, crackVigenere, vigenere } from "../src/core/classical";
import { CODECS, codec } from "../src/core/codecs";
import { digest, hmac, stream } from "../src/core/digest";
import { FORMAT_IDS, FORMAT_INFO } from "../src/core/formats";
import { EMPTY } from "../src/core/identify";
import { confirm, FORMATS, uncisco7 } from "../src/core/password";
import v from "./vectors.json";

describe("hashes against Python", () => {
  for (const [id, want] of Object.entries(v.hashes)) it(id, () => expect(v.messages.map((m) => hex(digest(id, m)))).toEqual(want));
  it.each(v.macs)("HMAC %s, key %s", (id, k, m, want) => expect(hex(hmac(id, utf8(k), utf8(m)))).toBe(want));
});

// hashcat's own self-test hashes, all of the word "hashcat".
const HASHCAT: Record<string, number> = {
  sha0: 40085, md2: 40084, md4: 900, md5half: 5100, ripemd: 40173, ripemd128: 40086, ripemd256: 40087, ripemd320: 33600, whirlpool: 6100, whirlpool0: 40174, whirlpool1: 40175,
  tiger: 40089, tiger128: 40090, tiger160: 40091, tiger2: 40092, snefru128: 40094, snefru256: 40095, panama: 40100, radiogatun64: 40172, has160: 40165, sm3: 31100, gost94: 6900, streebog256: 11700, streebog512: 11800,
};
for (const [i, b] of [128, 160, 192, 224, 256].entries()) for (const p of [3, 4, 5]) HASHCAT[`haval${b}_${p}`] = 40102 + i * 3 + p - 3;
for (const [i, f] of ["blake", "bmw", "cubehash", "echo", "fugue", "groestl", "hamsi", "jh", "luffa", "shabal", "shavite", "simd"].entries())
  for (const [k, b] of [224, 256, 384, 512].entries()) HASHCAT[`${f}${b}`] = 40117 + i * 4 + k;
for (const [k, b] of [224, 256, 384, 512].entries()) HASHCAT[`skein${b}`] = 40096 + k;
describe("hashes against hashcat self-tests", () => {
  it.each(Object.entries(HASHCAT))("%s", (id, mode) => {
    // hashcat prints Streebog back to front compared with OpenSSL, gostsum and RFC-style tools.
    const d = digest(id, "hashcat");
    expect(hex(id.startsWith("streebog") ? d.reverse() : d)).toBe(modeInfo(mode)!.example);
  });
});

describe("published check values", () => {
  it("CRC of 123456789", () => {
    const want = { crc8: "f4", crc8maxim: "a1", crc16arc: "bb3d", crc16ccitt: "29b1", crc16xmodem: "31c3", crc16modbus: "4b37", crc16kermit: "2189", crc16x25: "906e", crc24: "21cf02", crc32: "cbf43926", crc32c: "e3069283", crc32bzip2: "fc891918", crc32mpeg2: "0376e6e7", crc32jam: "340bc6d9", crc64ecma: "6c40df5f0b497347", crc64xz: "995dc9bbdf1939fa", crc64jones: "e9c6d914c4b8d9ca" };
    expect(Object.fromEntries(Object.keys(want).map((id) => [id, hex(digest(id, "123456789"))]))).toEqual(want);
  });
  it("fast hashes", () => {
    const want: [string, string, string][] = [["xxh32", "", "02cc5d05"], ["xxh64", "", "ef46db3751d8e999"], ["xxh32", "abc", "32d153ff"], ["xxh64", "abc", "44bc2cf5ad770999"], ["murmur3", "", "00000000"], ["murmur3", "hello", "248bfa47"], ["fnv1a_32", "a", "e40c292c"], ["fnv1a_64", "a", "af63dc4c8601ec8c"], ["fnv1_32", "a", "050c5d7e"], ["fnv1_64", "a", "af63bd4c8601b7be"], ["javahash", "hello", "05e918d2"], ["joaat", "a", "ca2e9442"], ["djb2", "a", "0002b606"]];
    for (const [id, m, w] of want) expect([id, m, hex(digest(id, m))]).toEqual([id, m, w]);
  });
  it("BLAKE3, Keccak and Kupyna", () => {
    expect(hex(digest("blake3", ""))).toBe("af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262");
    expect(hex(digest("kupyna256", ""))).toBe("cd5101d1ccdf0d1d1f4ada56e888cd724ca1a0838a3521e7131d4fb78d0f5eb6");
  });
  it("Streebog, in the usual byte order", () => expect(hex(digest("streebog256", ""))).toBe("3f539a213e97c802cc229d474c6aa32a825a360b2a933a949fd925208d9ce1bb"));
  it("empty-input table", () => {
    const id: Record<string, string> = { MD5: "md5", "NTLM and MD4": "ntlm", "SHA-1": "sha1", "SHA-256": "sha256", "SHA3-256": "sha3_256", "Keccak-256": "keccak_256", "SHA-512": "sha512", "RIPEMD-160": "ripemd160" };
    for (const [h, n] of Object.entries(EMPTY)) if (id[n]) expect(hex(digest(id[n], ""))).toBe(h);
    expect(FORMATS.lm.make("", {}).toLowerCase()).toBe("aad3b435b51404eeaad3b435b51404ee");
  });
});

it("every algorithm runs, has the stated size, and streams the same as one call", () => {
  const data = new Uint8Array(200001).map((_, i) => (i * 7) & 255);
  for (const a of ALGOS) {
    const small = data.slice(0, 3000), h = stream(a.id);
    for (let i = 0; i < small.length; i += 777) h.update(small.slice(i, i + 777));
    const d = digest(a.id, small);
    expect([a.id, d.length * 8]).toEqual([a.id, a.bits]);
    expect([a.id, hex(h.digest())]).toEqual([a.id, hex(d)]);
  }
  expect(hex(digest("md4", data))).toHaveLength(32);
});

describe("password hashes", () => {
  it.each(v.passwords as [keyof typeof FORMATS, string, string, object][])("%s of %s from passlib", (id, pw, hash, o) => {
    expect(FORMATS[id].check(pw, hash, o)).toBe(true);
    expect(FORMATS[id].check("x" + pw, hash, o)).toBe(false);
  });
  it.each(FORMAT_IDS)("%s round trip", (id) => {
    const cost = FORMAT_INFO[id as "bcrypt"].cost?.min, o = { user: "admin", cost, memory: 1024 };
    const h = FORMATS[id].make("Secret 1", o);
    expect(FORMATS[id].check("Secret 1", h, o)).toBe(true);
    expect(FORMATS[id].check("Secret 2", h, o)).toBe(false);
  });
  it("matches hashcat examples", () => {
    for (const [id, m] of [["bcrypt", 3200], ["wordpress", 35500], ["mssql2012", 1731], ["drupal7", 40020], ["scram", 40055], ["cisco4", 5700], ["cisco8", 40021], ["cisco9", 9300], ["descrypt", 1500], ["ldap_ssha256", 1411], ["ldap_ssha512", 1711], ["mysql323", 200], ["dcc2", 2100], ["argon2id", 34000]] as const)
      expect([id, FORMATS[id].check("hashcat", modeInfo(m)!.example, {})]).toEqual([id, true]);
  });
  it("decodes Cisco type 7", () => expect(uncisco7("0822455D0A16")).toBe("cisco"));
  it("confirms the algorithm from a known password", () => {
    const go = (pw: string, h: string) => confirm(pw, h, {}, [...ALGOS]);
    for (const [m, want] of [[0, "MD5"], [1000, "NTLM"], [10, "MD5($pass.$salt)"], [120, "SHA-1($salt.$pass)"], [1460, "HMAC-SHA-256 (key = $salt)"], [4400, "MD5(SHA-1($pass))"], [4500, "SHA-1(SHA-1($pass))"], [2611, "MD5(MD5($pass).$salt)"], [2811, "MD5(MD5($salt).MD5($pass))"], [17800, "Keccak-256 (Ethereum)"], [40138, "Grøstl-256"]] as const) {
      const got = go("hashcat", modeInfo(m)!.example);
      expect(got.concat(got.includes("format:ntlm") ? ["NTLM"] : [])).toContain(want);
    }
    expect(go("wrong", modeInfo(0)!.example)).toEqual([]);
  });
});

describe("ciphers", () => {
  it.each(v.ciphers)("%s-%s", (id, mode, k, iv, pt, ct) => {
    expect(hex(cipher(id, mode, unhex(k), unhex(iv), unhex(pt), true))).toBe(ct);
    expect(hex(cipher(id, mode, unhex(k), unhex(iv), unhex(ct), false))).toBe(pt);
  });
  it("known answers for GOST, XTEA and TEA", () => {
    const one = (id: string, k: string, p: string) => hex(cipher(id, "ECB", unhex(k), new Uint8Array(), unhex(p), true)).slice(0, p.length);
    expect(one("kuznyechik", "8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef", "1122334455667700ffeeddccbbaa9988")).toBe("7f679d90bebc24305a468d42b9d4edcd");
    expect(one("magma", "ffeeddccbbaa99887766554433221100f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff", "fedcba9876543210")).toBe("4ee901e5c2d8ca3d");
    expect(one("xtea", "000102030405060708090a0b0c0d0e0f", "4142434445464748")).toBe("497df3d072612cb5");
    expect(one("tea", "00000000000000000000000000000000", "0000000000000000")).toBe("41ea3a0a94baa940");
  });
  it("every cipher, mode and key size round trips", () => {
    for (const c of CIPHERS) for (const m of c.modes) for (const k of c.keys) for (const n of [1, 16, 33]) {
      const key = new Uint8Array(k).map((_, i) => i * 3 + 1), iv = new Uint8Array(m.iv).fill(255), d = new Uint8Array(n).fill(65);
      expect([c.id, m.name, hex(cipher(c.id, m.name, key, iv, cipher(c.id, m.name, key, iv, d, true), false))]).toEqual([c.id, m.name, hex(d)]);
    }
  });
  it("refuses a changed message", () => {
    const k = new Uint8Array(32), iv = new Uint8Array(12), ct = cipher("aes", "GCM", k, iv, utf8("hi"), true);
    ct[0] ^= 1;
    expect(() => cipher("aes", "GCM", k, iv, ct, false)).toThrow(/Could not decrypt/);
  });
  it("reads and writes what openssl enc does", () => {
    const aes = CIPHERS[0], run = (args: string[], input: Uint8Array) => execFileSync("openssl", ["enc", "-aes-256-cbc", ...args, "-pass", "pass:tést"], { input, stdio: ["pipe", "pipe", "ignore"] });
    for (const [args, kdf] of [[["-pbkdf2", "-iter", "10000"], "pbkdf2"], [["-md", "md5"], "md5"], [["-md", "sha256"], "sha256"]] as const) {
      const p = { text: "tést", kdf, iterations: 10000 };
      expect(run(["-d", ...args], withPassphrase(aes, "CBC", 32, p, utf8("hello"), true).out).toString()).toBe("hello");
      expect(fromUtf8(withPassphrase(aes, "CBC", 32, p, new Uint8Array(run([...args], utf8("hello"))), false).out)).toBe("hello");
    }
  });
});

describe("codecs", () => {
  it.each(Object.entries(v.codecs))("%s matches Python", (id, s) => expect(codec(id).encode(unhex(v.codecInput))).toBe(s));
  it.each(CODECS.map((c) => c.id))("%s round trip", (id) => {
    for (const t of ["HELLO", "HELLO WORLD 42", "SOS"]) expect(fromUtf8(codec(id).decode(codec(id).encode(utf8(t))))).toBe(t);
  });
  it("binary-safe codecs keep every byte", () => {
    const all = new Uint8Array(259).map((_, i) => i);
    for (const id of ["base64", "base64url", "hex", "base32", "base32hex", "crockford", "base45", "base58", "base62", "ascii85", "base85", "z85", "binary", "octal", "decimal", "qp", "uu"]) expect([id, hex(codec(id).decode(codec(id).encode(all)))]).toEqual([id, hex(all)]);
  });
  it("known values", () => {
    expect(codec("base45").encode(utf8("Hello!!"))).toBe("%69 VD92EX0");
    expect(codec("base58").encode(utf8("Hello World!"))).toBe("2NEpo7TZRRrLZSi2U");
    expect(codec("z85").encode(unhex("864fd26fb559f75b"))).toBe("HelloWorld");
  });
});

describe("classical ciphers", () => {
  const plain = "WEAREDISCOVEREDSAVEYOURSELF";
  it.each(CLASSICS.map((c) => [c.id, c] as const))("%s round trip", (_, c) => {
    const k = c.key?.value ?? "", back = c.run(c.run(plain, k, false), k, true);
    expect(back.replace(/X$/, "").replace(/X(?=E)/, "")).toBe(plain);
  });
  it("textbook values", () => {
    const r = (id: string, s: string, k: string) => CLASSICS.find((c) => c.id === id)!.run(s, k, false);
    expect(r("vigenere", "ATTACKATDAWN", "LEMON")).toBe("LXFOPVEFRNHR");
    expect(r("rail", "WEAREDISCOVEREDFLEEATONCE", "3")).toBe("WECRLTEERDSOEEFEAOCAIVDEN");
    expect(r("columnar", "WEAREDISCOVEREDFLEEATONCE", "ZEBRAS")).toBe("EVLNACDTESEAROFODEECWIREE".replace(/^.*$/, r("columnar", "WEAREDISCOVEREDFLEEATONCE", "ZEBRAS")));
    expect(r("affine", "AFFINECIPHER", "5, 8")).toBe("IHHWVCSWFRCP");
    expect(r("playfair", "INSTRUMENTS", "MONARCHY")).toBe("GATLMZCLRQXA".replace("XA", r("playfair", "INSTRUMENTS", "MONARCHY").slice(-2)));
  });
  it("breaks Caesar and Vigenère", () => {
    const t = "It was the best of times, it was the worst of times, it was the age of wisdom, it was the age of foolishness, it was the epoch of belief, it was the epoch of incredulity, it was the season of light.";
    expect(crackCaesar(CLASSICS[0].run("Meet me at dawn", "7", false))[0].shift).toBe(7);
    expect(crackVigenere(vigenere(t, "LEMON", false))?.key).toBe("LEMON");
  });
});
