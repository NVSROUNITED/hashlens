/** Checksums and fast non-cryptographic hashes. */
import { concat, fromUtf8 } from "./bytes";

export interface Stream {
  update(b: Uint8Array): unknown;
  digest(): Uint8Array;
}

const be = (v: bigint | number, bytes: number) => {
  const out = new Uint8Array(bytes);
  let x = BigInt(v);
  for (let i = bytes - 1; i >= 0; i--) (out[i] = Number(x & 255n)), (x >>= 8n);
  return out;
};

const reflect = (v: bigint, w: number) => {
  let r = 0n;
  for (let i = 0; i < w; i++) if ((v >> BigInt(i)) & 1n) r |= 1n << BigInt(w - 1 - i);
  return r;
};

// width, poly, init, reflected, xorout (RevEng catalogue parameters)
export const CRC: Record<string, [number, bigint, bigint, boolean, bigint]> = {
  crc8: [8, 0x07n, 0n, false, 0n],
  crc8maxim: [8, 0x31n, 0n, true, 0n],
  crc16arc: [16, 0x8005n, 0n, true, 0n],
  crc16ccitt: [16, 0x1021n, 0xffffn, false, 0n],
  crc16xmodem: [16, 0x1021n, 0n, false, 0n],
  crc16modbus: [16, 0x8005n, 0xffffn, true, 0n],
  crc16kermit: [16, 0x1021n, 0n, true, 0n],
  crc16x25: [16, 0x1021n, 0xffffn, true, 0xffffn],
  crc24: [24, 0x864cfbn, 0xb704cen, false, 0n],
  crc32: [32, 0x04c11db7n, 0xffffffffn, true, 0xffffffffn],
  crc32c: [32, 0x1edc6f41n, 0xffffffffn, true, 0xffffffffn],
  crc32bzip2: [32, 0x04c11db7n, 0xffffffffn, false, 0xffffffffn],
  crc32mpeg2: [32, 0x04c11db7n, 0xffffffffn, false, 0n],
  crc32jam: [32, 0x04c11db7n, 0xffffffffn, true, 0n],
  crc64ecma: [64, 0x42f0e1eba9ea3693n, 0n, false, 0n],
  crc64xz: [64, 0x42f0e1eba9ea3693n, 0xffffffffffffffffn, true, 0xffffffffffffffffn],
  crc64jones: [64, 0xad93d23594c935a9n, 0n, true, 0n],
};

const crc = (id: string): Stream => {
  const [w, poly, init, ref, xor] = CRC[id];
  const W = BigInt(w), mask = (1n << W) - 1n;
  const table: bigint[] = [];
  const p = ref ? reflect(poly, w) : poly;
  for (let i = 0; i < 256; i++) {
    let c = ref ? BigInt(i) : BigInt(i) << (W - 8n);
    for (let k = 0; k < 8; k++)
      c = ref ? (c & 1n ? (c >> 1n) ^ p : c >> 1n) : ((c >> (W - 1n)) & 1n ? (c << 1n) ^ p : c << 1n) & mask;
    table.push(c);
  }
  if (w <= 32) {
    // Plain 32-bit integers, left-aligned when not reflected, so large files stay quick.
    const shift = 32 - w;
    const t = Uint32Array.from(table, (x) => (ref ? Number(x) : (Number(x) << shift) >>> 0));
    let c = ref ? Number(reflect(init, w)) : (Number(init) << shift) >>> 0;
    return {
      update(b) {
        if (ref) for (let i = 0; i < b.length; i++) c = t[(c ^ b[i]) & 255] ^ (c >>> 8);
        else for (let i = 0; i < b.length; i++) c = t[((c >>> 24) ^ b[i]) & 255] ^ (c << 8);
      },
      digest: () => be(BigInt(ref ? c >>> 0 : c >>> shift) ^ xor, w / 8),
    };
  }
  let c = ref ? reflect(init, w) : init;
  return {
    update(b) {
      if (ref) for (const x of b) c = table[Number((c ^ BigInt(x)) & 255n)] ^ (c >> 8n);
      else for (const x of b) c = (table[Number((c >> (W - 8n)) & 255n) ^ x] ^ (c << 8n)) & mask;
    },
    digest: () => be(c ^ xor, w / 8),
  };
};

const fold = (init: number, step: (h: number, x: number) => number): (() => Stream) => () => {
  let h = init;
  return { update: (b) => { for (let i = 0; i < b.length; i++) h = step(h, b[i]); }, digest: () => be(h >>> 0, 4) };
};
const fold64 = (init: bigint, step: (h: bigint, x: bigint) => bigint): (() => Stream) => () => {
  let h = init;
  return { update: (b) => { for (const x of b) h = BigInt.asUintN(64, step(h, BigInt(x))); }, digest: () => be(h, 8) };
};
const whole = (fn: (b: Uint8Array) => Uint8Array): (() => Stream) => () => {
  const parts: Uint8Array[] = [];
  return { update: (b) => { parts.push(b.slice()); }, digest: () => fn(concat(...parts)) };
};
const rotl = (x: number, r: number) => (x << r) | (x >>> (32 - r));
const u32 = (b: Uint8Array, i: number) => b[i] | (b[i + 1] << 8) | (b[i + 2] << 16) | (b[i + 3] << 24);

export const xxh32 = (b: Uint8Array, seed = 0) => {
  const P1 = 0x9e3779b1, P2 = 0x85ebca77, P3 = 0xc2b2ae3d, P4 = 0x27d4eb2f, P5 = 0x165667b1;
  let i = 0, h: number;
  if (b.length >= 16) {
    let v1 = (seed + P1 + P2) | 0, v2 = (seed + P2) | 0, v3 = seed | 0, v4 = (seed - P1) | 0;
    const round = (v: number, o: number) => Math.imul(rotl((v + Math.imul(u32(b, o), P2)) | 0, 13), P1);
    for (; i <= b.length - 16; i += 16) (v1 = round(v1, i)), (v2 = round(v2, i + 4)), (v3 = round(v3, i + 8)), (v4 = round(v4, i + 12));
    h = (rotl(v1, 1) + rotl(v2, 7) + rotl(v3, 12) + rotl(v4, 18)) | 0;
  } else h = (seed + P5) | 0;
  h = (h + b.length) | 0;
  for (; i + 4 <= b.length; i += 4) h = Math.imul(rotl((h + Math.imul(u32(b, i), P3)) | 0, 17), P4);
  for (; i < b.length; i++) h = Math.imul(rotl((h + Math.imul(b[i], P5)) | 0, 11), P1);
  h = Math.imul(h ^ (h >>> 15), P2);
  h = Math.imul(h ^ (h >>> 13), P3);
  return be((h ^ (h >>> 16)) >>> 0, 4);
};

export const xxh64 = (b: Uint8Array, seed = 0n) => {
  const P1 = 0x9e3779b185ebca87n, P2 = 0xc2b2ae3d27d4eb4fn, P3 = 0x165667b19e3779f9n, P4 = 0x85ebca77c2b2ae63n, P5 = 0x27d4eb2f165667c5n;
  const m = (x: bigint) => BigInt.asUintN(64, x);
  const rot = (x: bigint, r: bigint) => m((x << r) | (x >> (64n - r)));
  const dv = new DataView(b.buffer, b.byteOffset, b.length);
  const round = (a: bigint, x: bigint) => m(rot(m(a + x * P2), 31n) * P1);
  let i = 0, h: bigint;
  if (b.length >= 32) {
    const v = [m(seed + P1 + P2), m(seed + P2), seed, m(seed - P1)];
    for (; i <= b.length - 32; i += 32) for (let k = 0; k < 4; k++) v[k] = round(v[k], dv.getBigUint64(i + 8 * k, true));
    h = m(rot(v[0], 1n) + rot(v[1], 7n) + rot(v[2], 12n) + rot(v[3], 18n));
    for (const x of v) h = m((h ^ round(0n, x)) * P1 + P4);
  } else h = m(seed + P5);
  h = m(h + BigInt(b.length));
  for (; i + 8 <= b.length; i += 8) h = m(rot(h ^ round(0n, dv.getBigUint64(i, true)), 27n) * P1 + P4);
  if (i + 4 <= b.length) (h = m(rot(h ^ m(BigInt(dv.getUint32(i, true)) * P1), 23n) * P2 + P3)), (i += 4);
  for (; i < b.length; i++) h = m(rot(h ^ m(BigInt(b[i]) * P5), 11n) * P1);
  h = m((h ^ (h >> 33n)) * P2);
  h = m((h ^ (h >> 29n)) * P3);
  return be(h ^ (h >> 32n), 8);
};

export const murmur3 = (b: Uint8Array, seed = 0) => {
  const mix = (k: number) => Math.imul(rotl(Math.imul(k, 0xcc9e2d51), 15), 0x1b873593);
  let h = seed | 0, i = 0;
  for (; i + 4 <= b.length; i += 4) h = (Math.imul(rotl(h ^ mix(u32(b, i)), 13), 5) + 0xe6546b64) | 0;
  let k = 0;
  for (let j = b.length - 1; j >= i; j--) k = (k << 8) | b[j];
  if (i < b.length) h ^= mix(k);
  h ^= b.length;
  h = Math.imul(h ^ (h >>> 16), 0x85ebca6b);
  h = Math.imul(h ^ (h >>> 13), 0xc2b2ae35);
  return be((h ^ (h >>> 16)) >>> 0, 4);
};

const adler32 = (): Stream => {
  let a = 1, s = 0;
  return {
    update(b) { for (let i = 0; i < b.length; i++) (a = (a + b[i]) % 65521), (s = (s + a) % 65521); },
    digest: () => be(BigInt(s) * 65536n + BigInt(a), 4),
  };
};
const fletcher16 = (): Stream => {
  let a = 0, s = 0;
  return { update(b) { for (const x of b) (a = (a + x) % 255), (s = (s + a) % 255); }, digest: () => new Uint8Array([s, a]) };
};
const xor8 = (): Stream => {
  let h = 0;
  return { update(b) { for (const x of b) h ^= x; }, digest: () => new Uint8Array([h]) };
};
const joaat = (): Stream => {
  let h = 0;
  return {
    update(b) { for (const x of b) (h = (h + x) | 0), (h = (h + (h << 10)) | 0), (h ^= h >>> 6); },
    digest() {
      let f = (h + (h << 3)) | 0;
      f ^= f >>> 11;
      return be((f + (f << 15)) >>> 0, 4);
    },
  };
};

export const CHECKSUMS: Record<string, () => Stream> = {
  ...Object.fromEntries(Object.keys(CRC).map((id) => [id, () => crc(id)])),
  adler32, fletcher16, xor8, joaat,
  sum32: fold(0, (h, x) => (h + x) | 0),
  fnv1_32: fold(0x811c9dc5, (h, x) => Math.imul(h, 0x01000193) ^ x),
  fnv1a_32: fold(0x811c9dc5, (h, x) => Math.imul(h ^ x, 0x01000193)),
  fnv1_64: fold64(0xcbf29ce484222325n, (h, x) => BigInt.asUintN(64, h * 0x100000001b3n) ^ x),
  fnv1a_64: fold64(0xcbf29ce484222325n, (h, x) => (h ^ x) * 0x100000001b3n),
  djb2: fold(5381, (h, x) => (Math.imul(h, 33) + x) | 0),
  djb2a: fold(5381, (h, x) => Math.imul(h, 33) ^ x),
  sdbm: fold(0, (h, x) => (Math.imul(h, 65599) + x) | 0),
  xxh32: whole((b) => xxh32(b)),
  xxh64: whole((b) => xxh64(b)),
  murmur3: whole((b) => murmur3(b)),
  // Java hashes UTF-16 code units rather than bytes.
  javahash: whole((b) => {
    let h = 0;
    const s = fromUtf8(b);
    for (let i = 0; i < s.length; i++) h = (Math.imul(h, 31) + s.charCodeAt(i)) | 0;
    return be(h >>> 0, 4);
  }),
};
