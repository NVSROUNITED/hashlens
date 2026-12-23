export type Bytes = Uint8Array<ArrayBuffer>;

export const utf8 = (s: string): Bytes => new TextEncoder().encode(s) as Bytes;
export const fromUtf8 = (b: Uint8Array, fatal = false) => new TextDecoder("utf-8", { fatal, ignoreBOM: true }).decode(b);
export const latin1 = (b: Uint8Array) => {
  let s = "";
  for (let i = 0; i < b.length; i += 8192) s += String.fromCharCode(...b.subarray(i, i + 8192));
  return s;
};
export const fromLatin1 = (s: string): Bytes => Uint8Array.from(s, (c) => c.charCodeAt(0) & 255);
export const utf16le = (s: string): Bytes => {
  const b = new Uint8Array(s.length * 2);
  for (let i = 0; i < s.length; i++) {
    b[2 * i] = s.charCodeAt(i) & 255;
    b[2 * i + 1] = s.charCodeAt(i) >> 8;
  }
  return b;
};
export const concat = (...parts: Uint8Array[]): Bytes => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) out.set(p, o), (o += p.length);
  return out;
};
export const random = (n: number): Bytes => crypto.getRandomValues(new Uint8Array(n));
export const equal = (a: Uint8Array, b: Uint8Array) => {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
};

const HEX = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, "0"));
export const hex = (b: Uint8Array) => {
  let s = "";
  for (const x of b) s += HEX[x];
  return s;
};
export const unhex = (s: string): Bytes => {
  const t = s.replace(/0x|\\x|[\s:,-]/gi, "");
  if (/[^0-9a-f]/i.test(t)) throw new Error("Hex can only contain 0-9 and a-f.");
  if (t.length % 2) throw new Error("Hex needs an even number of digits.");
  return Uint8Array.from(t.match(/../g) ?? [], (x) => parseInt(x, 16));
};

export const b64 = (b: Uint8Array) => btoa(latin1(b));
export const b64url = (b: Uint8Array) => b64(b).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
export const unb64 = (s: string): Bytes => {
  const t = s.replace(/\s/g, "").replace(/-/g, "+").replace(/_/g, "/").replace(/=+$/, "");
  if (/[^A-Za-z0-9+/]/.test(t) || t.length % 4 === 1) throw new Error("This is not valid Base64.");
  return fromLatin1(atob(t + "=".repeat((4 - (t.length % 4)) % 4)));
};

/** Shannon entropy in bits per symbol. */
export const entropy = (b: ArrayLike<number>) => {
  const f = new Map<number, number>();
  for (let i = 0; i < b.length; i++) f.set(b[i], (f.get(b[i]) ?? 0) + 1);
  let h = 0;
  for (const n of f.values()) h -= (n / b.length) * Math.log2(n / b.length);
  return h;
};

/** Decode as UTF-8 and return the text only when it looks like something a person wrote. */
export const readable = (b: Uint8Array): string | null => {
  if (!b.length) return null;
  try {
    const s = fromUtf8(b, true);
    // eslint-disable-next-line no-control-regex
    if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\ufffd]/.test(s)) return null;
    return s;
  } catch {
    return null;
  }
};
