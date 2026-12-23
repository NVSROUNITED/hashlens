/** Reversible encodings. Each works on bytes one way and text the other. */
import { b64, b64url, fromUtf8, hex, latin1, unb64, unhex, utf8 } from "./bytes";

export interface Codec {
  id: string;
  name: string;
  encode(b: Uint8Array): string;
  decode(s: string): Uint8Array;
}

/** Bits-per-character encodings such as Base32. */
const radix = (alphabet: string, bits: number, padTo: number) => ({
  encode(b: Uint8Array) {
    let acc = 0, n = 0, s = "";
    for (const x of b) {
      acc = (acc << 8) | x;
      n += 8;
      while (n >= bits) (n -= bits), (s += alphabet[(acc >> n) & ((1 << bits) - 1)]);
      acc &= (1 << n) - 1;
    }
    if (n) s += alphabet[(acc << (bits - n)) & ((1 << bits) - 1)];
    while (padTo && s.length % padTo) s += "=";
    return s;
  },
  decode(t: string) {
    let acc = 0, n = 0;
    const out: number[] = [];
    for (const c of t.replace(/[\s=]/g, "")) {
      const v = alphabet.indexOf(c);
      if (v < 0) throw new Error(`"${c}" is not in this alphabet.`);
      acc = (acc << bits) | v;
      n += bits;
      if (n >= 8) (n -= 8), out.push((acc >> n) & 255);
      acc &= (1 << n) - 1;
    }
    return Uint8Array.from(out);
  },
});

const bigBase = (alphabet: string) => ({
  encode(b: Uint8Array) {
    const d: number[] = [];
    for (const x of b) {
      let c = x;
      for (let i = 0; i < d.length; i++) (c += d[i] << 8), (d[i] = c % alphabet.length), (c = (c / alphabet.length) | 0);
      while (c) d.push(c % alphabet.length), (c = (c / alphabet.length) | 0);
    }
    let z = 0;
    while (z < b.length && !b[z]) z++;
    return alphabet[0].repeat(z) + d.reverse().map((i) => alphabet[i]).join("");
  },
  decode(t: string) {
    t = t.trim();
    const d: number[] = [];
    for (const ch of t) {
      let c = alphabet.indexOf(ch);
      if (c < 0) throw new Error(`"${ch}" is not in this alphabet.`);
      for (let i = 0; i < d.length; i++) (c += d[i] * alphabet.length), (d[i] = c & 255), (c >>= 8);
      while (c) d.push(c & 255), (c >>= 8);
    }
    let z = 0;
    while (z < t.length && t[z] === alphabet[0]) z++;
    return Uint8Array.from([...Array<number>(z).fill(0), ...d.reverse()]);
  },
});

const base85 = (alphabet: string, ascii: boolean) => ({
  encode(b: Uint8Array) {
    let s = "";
    for (let i = 0; i < b.length; i += 4) {
      const n = Math.min(4, b.length - i);
      let v = 0;
      for (let k = 0; k < 4; k++) v = v * 256 + (b[i + k] ?? 0);
      if (ascii && n === 4 && v === 0) { s += "z"; continue; }
      let t = "";
      for (let k = 0; k < 5; k++) (t = alphabet[v % 85] + t), (v = Math.floor(v / 85));
      s += t.slice(0, n + 1);
    }
    return s;
  },
  decode(t: string) {
    t = t.replace(/^\s*<~|~>\s*$/g, "").replace(/\s/g, "");
    if (ascii) t = t.replace(/z/g, "!!!!!");
    const out: number[] = [];
    for (let i = 0; i < t.length; i += 5) {
      const c = t.slice(i, i + 5);
      if (c.length === 1) throw new Error("The last group is too short.");
      let v = 0;
      for (const ch of c.padEnd(5, alphabet[84])) {
        const d = alphabet.indexOf(ch);
        if (d < 0) throw new Error(`"${ch}" is not in this alphabet.`);
        v = v * 85 + d;
      }
      if (v > 0xffffffff) throw new Error("This is not valid Base85.");
      out.push(...[v / 2 ** 24, v / 65536, v / 256, v].map((x) => Math.floor(x) & 255).slice(0, c.length - 1));
    }
    return Uint8Array.from(out);
  },
});
const A85 = Array.from({ length: 85 }, (_, i) => String.fromCharCode(33 + i)).join("");
const Z85 = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?&<>()[]{}@%$#";
const RFC1924 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~";
const B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const B45 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";
export const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

export const MORSE: Record<string, string> = Object.fromEntries(
  "A.- B-... C-.-. D-.. E. F..-. G--. H.... I.. J.--- K-.- L.-.. M-- N-. O--- P.--. Q--.- R.-. S... T- U..- V...- W.-- X-..- Y-.-- Z--.. 0----- 1.---- 2..--- 3...-- 4....- 5..... 6-.... 7--... 8---.. 9----. ..-.-.- ,--..-- ?..--.. '.----. !-.-.-- /-..-. (-.--. )-.--.- &.-... :---... ;-.-.-. =-...- +.-.-. --....- _..--.- \".-..-. @.--.-."
    .split(" ").map((x) => [x[0], x.slice(1)]));
const UNMORSE = Object.fromEntries(Object.entries(MORSE).map(([k, v]) => [v, k]));
const ENTITY: Record<string, string> = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: "\u00a0", copy: "©", reg: "®", euro: "€", pound: "£", hellip: "…", mdash: "—", ndash: "–" };

const numbers = (base: number, width: number) => ({
  encode: (b: Uint8Array) => Array.from(b, (x) => x.toString(base).padStart(width, "0")).join(" "),
  decode: (s: string) => {
    let parts = s.trim().split(/[\s,;]+/).filter(Boolean);
    if (base === 2 && parts.length === 1) parts = parts[0].match(/.{1,8}/g) ?? [];
    return Uint8Array.from(parts, (p) => {
      const v = parseInt(p, base);
      if (!Number.isInteger(v) || v > 255 || v.toString(base) !== (p.replace(/^0+(?=.)/, ""))) throw new Error(`"${p}" is not a byte in base ${base}.`);
      return v;
    });
  },
});

export const CODECS: Codec[] = [
  { id: "base64", name: "Base64", encode: b64, decode: unb64 },
  { id: "base64url", name: "Base64 URL-safe", encode: b64url, decode: unb64 },
  { id: "hex", name: "Hexadecimal", encode: hex, decode: unhex },
  { id: "base32", name: "Base32", ...radix("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 5, 8) },
  { id: "base32hex", name: "Base32 hex", ...radix("0123456789ABCDEFGHIJKLMNOPQRSTUV", 5, 8) },
  { id: "crockford", name: "Base32 Crockford", ...radix("0123456789ABCDEFGHJKMNPQRSTVWXYZ", 5, 0) },
  { id: "base45", name: "Base45",
    encode: (b) => { let s = ""; for (let i = 0; i < b.length; i += 2) { let v = i + 1 < b.length ? b[i] * 256 + b[i + 1] : b[i]; for (let k = i + 1 < b.length ? 3 : 2; k--; v = Math.floor(v / 45)) s += B45[v % 45]; } return s; },
    decode: (t) => {
      const out: number[] = [];
      for (let i = 0; i < t.length; i += 3) {
        const d = Array.from(t.slice(i, i + 3), (c) => B45.indexOf(c));
        const v = d.reduce((a, x, k) => a + x * 45 ** k, 0);
        if (d.includes(-1) || d.length === 1 || v > (d.length === 3 ? 65535 : 255)) throw new Error("This is not valid Base45.");
        out.push(...(d.length === 3 ? [v >> 8, v & 255] : [v]));
      }
      return Uint8Array.from(out);
    } },
  { id: "base58", name: "Base58 (Bitcoin)", ...bigBase(B58) },
  { id: "base62", name: "Base62", ...bigBase(B62) },
  { id: "ascii85", name: "Ascii85", ...base85(A85, true) },
  { id: "base85", name: "Base85 (Git, Python)", ...base85(RFC1924, false) },
  { id: "z85", name: "Z85 (ZeroMQ)", ...base85(Z85, false) },
  { id: "url", name: "URL percent", encode: (b) => encodeURIComponent(fromUtf8(b)).replace(/[!'()*]/g, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase()),
    decode: (s) => { try { return utf8(decodeURIComponent(s.replace(/\+/g, " "))); } catch { throw new Error("A % is not followed by two hex digits."); } } },
  { id: "html", name: "HTML entities", encode: (b) => fromUtf8(b).replace(/[&<>"'\u0080-\u{10ffff}]/gu, (c) => `&#${c.codePointAt(0)};`),
    decode: (s) => utf8(s.replace(/&(?:#x([0-9a-f]+)|#(\d+)|(\w+));/gi, (m, h, d, n) => (n ? ENTITY[n] ?? m : String.fromCodePoint(Math.min(0x10ffff, h ? parseInt(h, 16) : +d))))) },
  { id: "unicode", name: "Unicode escapes", encode: (b) => Array.from({ length: fromUtf8(b).length }, (_, i) => "\\u" + fromUtf8(b).charCodeAt(i).toString(16).padStart(4, "0")).join(""),
    decode: (s) => utf8(s.replace(/\\u\{([0-9a-f]+)\}|\\u([0-9a-f]{4})|\\x([0-9a-f]{2})/gi, (_, a, b, c) => String.fromCodePoint(parseInt(a ?? b ?? c, 16)))) },
  { id: "binary", name: "Binary", ...numbers(2, 8) },
  { id: "octal", name: "Octal", ...numbers(8, 3) },
  { id: "decimal", name: "Decimal bytes", ...numbers(10, 1) },
  { id: "qp", name: "Quoted-printable", encode: (b) => latin1(b).replace(/[^\x20-\x3c\x3e-\x7e\r\n]/g, (c) => "=" + c.charCodeAt(0).toString(16).toUpperCase().padStart(2, "0")),
    decode: (s) => Uint8Array.from(latin1(utf8(s)).replace(/=\r?\n/g, "").replace(/=([0-9a-f]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16))), (c) => c.charCodeAt(0)) },
  { id: "uu", name: "UUencode",
    encode: (b) => { let s = "begin 644 data\n"; const c = (v: number) => (v ? String.fromCharCode(32 + v) : "`"); for (let i = 0; i < b.length; i += 45) { const l = b.slice(i, i + 45); s += c(l.length); for (let k = 0; k < l.length; k += 3) { const v = (l[k] << 16) | ((l[k + 1] ?? 0) << 8) | (l[k + 2] ?? 0); s += c(v >> 18) + c((v >> 12) & 63) + c((v >> 6) & 63) + c(v & 63); } s += "\n"; } return s + "`\nend"; },
    decode: (s) => {
      const out: number[] = [];
      for (const l of s.split(/\r?\n/)) {
        if (!l || /^(begin \d|end$)/.test(l)) continue;
        const n = (l.charCodeAt(0) - 32) & 63, line: number[] = [];
        for (let k = 1; line.length < n; k += 4) { const v = [0, 1, 2, 3].reduce((a, j) => (a << 6) | (((l.charCodeAt(k + j) || 32) - 32) & 63), 0); line.push((v >> 16) & 255, (v >> 8) & 255, v & 255); }
        out.push(...line.slice(0, n));
      }
      return Uint8Array.from(out);
    } },
  { id: "morse", name: "Morse code", encode: (b) => fromUtf8(b).toUpperCase().split(/\s+/).map((w) => Array.from(w, (c) => MORSE[c] ?? "").filter(Boolean).join(" ")).join(" / "),
    decode: (s) => utf8(s.trim().replace(/[·•]/g, ".").replace(/[–—−_]/g, "-").split(/\s*[/|]\s*|\s{3,}/).map((w) => w.split(/\s+/).map((c) => { if (c && !UNMORSE[c]) throw new Error(`"${c}" is not a Morse letter.`); return UNMORSE[c] ?? ""; }).join("")).join(" ")) },
  { id: "rot47", name: "ROT47", encode: (b) => rot47(fromUtf8(b)), decode: (s) => utf8(rot47(s)) },
  { id: "reverse", name: "Reversed text", encode: (b) => [...fromUtf8(b)].reverse().join(""), decode: (s) => utf8([...s].reverse().join("")) },
];
const rot47 = (s: string) => s.replace(/[!-~]/g, (c) => String.fromCharCode(33 + ((c.charCodeAt(0) + 14) % 94)));
export const codec = (id: string) => CODECS.find((c) => c.id === id)!;
