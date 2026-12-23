import { cbc, cfb, ctr, ecb, gcm, gcmsiv } from "@noble/ciphers/aes.js";
import { chacha20, chacha20poly1305, xchacha20, xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { salsa20, xsalsa20, xsalsa20poly1305 } from "@noble/ciphers/salsa.js";
import { pbkdf2 } from "@noble/hashes/pbkdf2.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { md5 } from "@noble/hashes/legacy.js";
import CryptoJS from "crypto-js";
import * as kuz from "@li0ard/kuznyechik";
import * as magma from "@li0ard/magma";
import { concat, fromLatin1, hex, latin1, random, unhex, utf8 } from "./bytes";
import { CIPHERS, type CipherInfo } from "./cipherinfo";

type Fn = (key: Uint8Array, iv: Uint8Array, data: Uint8Array, encrypt: boolean) => Uint8Array;

const pad = (d: Uint8Array, n: number) => {
  const k = n - (d.length % n);
  return concat(d, new Uint8Array(k).fill(k));
};
const unpad = (d: Uint8Array, n: number) => {
  const k = d[d.length - 1];
  if (!d.length || d.length % n || !k || k > n || d.slice(-k).some((x) => x !== k)) throw new Error("Wrong key, IV or mode: the padding does not check out.");
  return d.slice(0, -k);
};

/** Build ECB/CBC/CFB/OFB/CTR around a single-block function. */
const modes = (size: number, make: (key: Uint8Array) => { enc(b: Uint8Array): Uint8Array; dec(b: Uint8Array): Uint8Array }) => (mode: string): Fn => (key, iv, data, encrypt) => {
  const c = make(key), xor = (a: Uint8Array, b: Uint8Array) => a.map((x, i) => x ^ b[i]);
  if (mode === "ECB" || mode === "CBC") {
    if (encrypt) data = pad(data, size);
    else if (!data.length || data.length % size) throw new Error(`The ciphertext length has to be a multiple of ${size} bytes.`);
  }
  const out = new Uint8Array(data.length);
  let prev = iv.slice();
  for (let o = 0; o < data.length; o += size) {
    const b = data.slice(o, o + size);
    let r: Uint8Array;
    if (mode === "ECB") r = encrypt ? c.enc(b) : c.dec(b);
    else if (mode === "CBC") {
      r = encrypt ? c.enc(xor(b, prev)) : xor(c.dec(b), prev);
      prev = encrypt ? r.slice() : b;
    } else {
      const k = c.enc(prev);
      r = xor(b, k);
      if (mode === "CFB") prev = encrypt ? concat(r, prev.slice(r.length)) : concat(b, prev.slice(b.length));
      else if (mode === "OFB") prev = k.slice();
      else for (let i = size - 1; i >= 0 && ++prev[i] === 256; i--);
      if (mode === "CTR") prev = prev.slice();
    }
    out.set(r, o);
  }
  return encrypt || (mode !== "ECB" && mode !== "CBC") ? out : unpad(out, size);
};

const wa = (b: Uint8Array) => CryptoJS.enc.Latin1.parse(latin1(b));
const raw = (w: CryptoJS.lib.WordArray) => fromLatin1(w.toString(CryptoJS.enc.Latin1));
const cjsBlock = (algo: typeof CryptoJS.DES) => (key: Uint8Array) => {
  const k = wa(key), o = { mode: CryptoJS.mode.ECB, padding: CryptoJS.pad.NoPadding };
  return {
    enc: (b: Uint8Array) => raw(algo.encrypt(wa(b), k, o).ciphertext),
    dec: (b: Uint8Array) => raw(algo.decrypt(CryptoJS.lib.CipherParams.create({ ciphertext: wa(b) }), k, o)),
  };
};
const cjsStream = (algo: typeof CryptoJS.RC4, withIv = false): Fn => (key, iv, data) =>
  raw(algo.encrypt(wa(data), wa(key), withIv ? { iv: wa(iv) } as never : undefined).ciphertext);

const SM4_S = unhex("d690e9fecce13db716b614c228fb2c052b679a762abe04c3aa441326498606999c4250f491ef987a33540b43edcfac62e4b31ca9c908e89580df94fa758f3fa64707a7fcf37317ba83593c19e6854fa8686b81b27164da8bf8eb0f4b70569d351e240e5e6358d1a225227c3b01217887d40046579fd327524c3602e7a0c4c89eeabf8ad240c738b5a3f7f2cef96115a1e0ae5da49b341a55ad933230f58cb1e31df6e22e8266ca60c02923ab0d534e6fd5db3745defd8e2f03ff6a726d6c5b518d1baf92bbddbc7f11d95c411f105ad80ac13188a5cd7bbd2d74d012b8e5b4b08969974a0c96777e65b9f109c56ec68418f07dec3adc4d2079ee5f3ed7cb3948");
const rotl = (x: number, n: number) => (x << n) | (x >>> (32 - n));
const sm4 = (key: Uint8Array) => {
  const words = (b: Uint8Array) => [0, 4, 8, 12].map((i) => (b[i] << 24) | (b[i + 1] << 16) | (b[i + 2] << 8) | b[i + 3]);
  const sub = (x: number) => (SM4_S[x >>> 24] << 24) | (SM4_S[(x >>> 16) & 255] << 16) | (SM4_S[(x >>> 8) & 255] << 8) | SM4_S[x & 255];
  const fk = [0xa3b1bac6, 0x56aa3350, 0x677d9197, 0xb27022dc];
  const k = words(key).map((x, i) => x ^ fk[i]);
  for (let i = 0; i < 32; i++) {
    let ck = 0;
    for (let j = 0; j < 4; j++) ck = (ck << 8) | (((4 * i + j) * 7) & 255);
    const t = sub(k[i + 1] ^ k[i + 2] ^ k[i + 3] ^ ck);
    k.push(k[i] ^ t ^ rotl(t, 13) ^ rotl(t, 23));
  }
  const rk = k.slice(4);
  const run = (b: Uint8Array, keys: number[]) => {
    const x = words(b);
    for (let i = 0; i < 32; i++) {
      const t = sub(x[i + 1] ^ x[i + 2] ^ x[i + 3] ^ keys[i]);
      x.push(x[i] ^ t ^ rotl(t, 2) ^ rotl(t, 10) ^ rotl(t, 18) ^ rotl(t, 24));
    }
    return Uint8Array.from([35, 34, 33, 32].flatMap((i) => [x[i] >>> 24, x[i] >>> 16, x[i] >>> 8, x[i]].map((v) => v & 255)));
  };
  const back = [...rk].reverse();
  return { enc: (b: Uint8Array) => run(b, rk), dec: (b: Uint8Array) => run(b, back) };
};

const DELTA = 0x9e3779b9;
const pair = (b: Uint8Array) => { const d = new DataView(b.buffer, b.byteOffset); return [d.getUint32(0), d.getUint32(4)]; };
const unpair = (a: number, c: number) => { const o = new Uint8Array(8), d = new DataView(o.buffer); d.setUint32(0, a >>> 0); d.setUint32(4, c >>> 0); return o; };
const quad = (k: Uint8Array) => { const d = new DataView(k.buffer, k.byteOffset); return [0, 4, 8, 12].map((i) => d.getUint32(i)); };
const tea = (key: Uint8Array) => {
  const k = quad(key), f = (v: number, s: number, a: number, b: number) => ((v << 4) + a) ^ (v + s) ^ ((v >>> 5) + b);
  return {
    enc(b: Uint8Array) { let [x, y] = pair(b), s = 0; for (let i = 0; i < 32; i++) (s = (s + DELTA) | 0), (x = (x + f(y, s, k[0], k[1])) | 0), (y = (y + f(x, s, k[2], k[3])) | 0); return unpair(x, y); },
    dec(b: Uint8Array) { let [x, y] = pair(b), s = Math.imul(DELTA, 32); for (let i = 0; i < 32; i++) (y = (y - f(x, s, k[2], k[3])) | 0), (x = (x - f(y, s, k[0], k[1])) | 0), (s = (s - DELTA) | 0); return unpair(x, y); },
  };
};
const xtea = (key: Uint8Array) => {
  const k = quad(key), f = (v: number) => (((v << 4) ^ (v >>> 5)) + v) | 0;
  return {
    enc(b: Uint8Array) { let [x, y] = pair(b), s = 0; for (let i = 0; i < 32; i++) (x = (x + (f(y) ^ (s + k[s & 3]))) | 0), (s = (s + DELTA) | 0), (y = (y + (f(x) ^ (s + k[(s >>> 11) & 3]))) | 0); return unpair(x, y); },
    dec(b: Uint8Array) { let [x, y] = pair(b), s = Math.imul(DELTA, 32); for (let i = 0; i < 32; i++) (y = (y - (f(x) ^ (s + k[(s >>> 11) & 3]))) | 0), (s = (s - DELTA) | 0), (x = (x - (f(y) ^ (s + k[s & 3]))) | 0); return unpair(x, y); },
  };
};

const BLOCK: Record<string, (mode: string) => Fn> = {
  des: modes(8, cjsBlock(CryptoJS.DES)),
  des3: modes(8, cjsBlock(CryptoJS.TripleDES)),
  blowfish: modes(8, cjsBlock((CryptoJS as unknown as { Blowfish: typeof CryptoJS.DES }).Blowfish)),
  sm4: modes(16, sm4),
  tea: modes(8, tea),
  xtea: modes(8, xtea),
  kuznyechik: modes(16, (k) => { const c = new kuz.Kuznyechik(k); return { enc: (b) => c.encryptBlock(b), dec: (b) => c.decryptBlock(b) }; }),
  magma: modes(8, (k) => { const c = new magma.Magma(k); return { enc: (b) => c.encryptBlock(b), dec: (b) => c.decryptBlock(b) }; }),
};

const NOBLE: Record<string, Fn> = {
  "aes/ECB": (k, _, d, e) => (e ? ecb(k).encrypt(d) : ecb(k).decrypt(d)),
  "aes/CBC": (k, iv, d, e) => (e ? cbc(k, iv).encrypt(d) : cbc(k, iv).decrypt(d)),
  "aes/CTR": (k, iv, d) => ctr(k, iv).encrypt(d),
  "aes/CFB": (k, iv, d, e) => (e ? cfb(k, iv).encrypt(d) : cfb(k, iv).decrypt(d)),
  "aes/OFB": modes(16, (k) => { const c = () => ecb(k, { disablePadding: true }); return { enc: (b) => c().encrypt(b), dec: (b) => c().decrypt(b) }; })("OFB"),
  "aes/GCM": (k, iv, d, e) => (e ? gcm(k, iv).encrypt(d) : gcm(k, iv).decrypt(d)),
  "aes/GCM-SIV": (k, iv, d, e) => (e ? gcmsiv(k, iv).encrypt(d) : gcmsiv(k, iv).decrypt(d)),
  "chacha20/Poly1305": (k, iv, d, e) => (e ? chacha20poly1305(k, iv).encrypt(d) : chacha20poly1305(k, iv).decrypt(d)),
  "chacha20/Stream": (k, iv, d) => chacha20(k, iv, d),
  "xchacha20/Poly1305": (k, iv, d, e) => (e ? xchacha20poly1305(k, iv).encrypt(d) : xchacha20poly1305(k, iv).decrypt(d)),
  "xchacha20/Stream": (k, iv, d) => xchacha20(k, iv, d),
  "salsa20/Stream": (k, iv, d) => salsa20(k, iv, d),
  "xsalsa20/Poly1305": (k, iv, d, e) => (e ? xsalsa20poly1305(k, iv).encrypt(d) : xsalsa20poly1305(k, iv).decrypt(d)),
  "xsalsa20/Stream": (k, iv, d) => xsalsa20(k, iv, d),
  "rc4/Stream": cjsStream(CryptoJS.RC4),
  "rabbit/Stream": cjsStream(CryptoJS.Rabbit, true),
  "xor/Stream": (k, _, d) => d.map((x, i) => x ^ k[i % k.length]),
};

export const cipher = (id: string, mode: string, key: Uint8Array, iv: Uint8Array, data: Uint8Array, encrypt: boolean) => {
  const info = CIPHERS.find((c) => c.id === id)!, m = info.modes.find((x) => x.name === mode)!;
  if (!info.anyKey && !info.keys.includes(key.length)) throw new Error(`${info.name} needs a key of ${info.keys.join(", ").replace(/, (\d+)$/, " or $1")} bytes. This one has ${key.length}.`);
  if (!key.length) throw new Error("Enter a key.");
  if (iv.length !== m.iv) throw new Error(`${info.name}-${mode} needs an IV of ${m.iv} bytes. This one has ${iv.length}.`);
  const fn = NOBLE[`${id}/${mode}`] ?? BLOCK[id](mode);
  try {
    return fn(key, iv, data, encrypt);
  } catch (e) {
    const msg = (e as Error).message;
    if (!encrypt && /tag|padding|decrypt/i.test(msg)) throw new Error("Could not decrypt. The key, IV or mode is wrong, or the data was changed.");
    throw e;
  }
};

export interface Passphrase { text: string; kdf: "pbkdf2" | "md5" | "sha256"; iterations: number }

/** The key derivations that `openssl enc` uses. */
const derive = (p: Passphrase, salt: Uint8Array, n: number) => {
  const pw = utf8(p.text);
  if (p.kdf === "pbkdf2") return pbkdf2(sha256, pw, salt, { c: p.iterations, dkLen: n });
  const h = p.kdf === "md5" ? md5 : sha256;
  let d: Uint8Array = new Uint8Array(), out: Uint8Array = new Uint8Array();
  while (out.length < n) (d = h(concat(d, pw, salt))), (out = concat(out, d));
  return out.slice(0, n);
};

/** Passphrase mode writes OpenSSL's "Salted__" container, so `openssl enc` can read it for the ciphers it knows. */
export const withPassphrase = (info: CipherInfo, mode: string, keyLen: number, p: Passphrase, data: Uint8Array, encrypt: boolean, salt = random(8)) => {
  const iv = info.modes.find((x) => x.name === mode)!.iv;
  if (!p.text) throw new Error("Enter a passphrase.");
  if (!encrypt) {
    if (latin1(data.slice(0, 8)) !== "Salted__") throw new Error("Passphrase mode expects data that starts with Salted__. To decrypt this, switch to a raw key.");
    salt = data.slice(8, 16) as typeof salt;
    data = data.slice(16);
  }
  const k = derive(p, salt, keyLen + iv);
  const out = cipher(info.id, mode, k.slice(0, keyLen), k.slice(keyLen), data, encrypt);
  return { out: encrypt ? concat(utf8("Salted__"), salt, out) : out, key: hex(k.slice(0, keyLen)), iv: hex(k.slice(keyLen)), salt: hex(salt) };
};
