import { sha256, sha224, sha384, sha512, sha512_224, sha512_256 } from "@noble/hashes/sha2.js";
import { md5, ripemd160, sha1 } from "@noble/hashes/legacy.js";
import * as s3 from "@noble/hashes/sha3.js";
import { kt128, turboshake128, turboshake256 } from "@noble/hashes/sha3-addons.js";
import { blake2b, blake2s } from "@noble/hashes/blake2.js";
import { blake3 } from "@noble/hashes/blake3.js";
import { Streebog256, Streebog512 } from "@li0ard/streebog";
import { gost341194, sboxes } from "@li0ard/gost341194";
import { kupyna256, kupyna384, kupyna512 } from "@li0ard/kupyna";
import Ripemd from "crypto-api/src/hasher/ripemd.mjs";
import Has160 from "crypto-api/src/hasher/has160.mjs";
import Snefru from "crypto-api/src/hasher/snefru.mjs";
import Sm3 from "crypto-api/src/hasher/sm3.mjs";
import { SPH_ALGOS, SPH_WASM } from "../data/sphlib";
import { algo } from "./algos";
import { concat, fromLatin1, fromUtf8, latin1, unb64, utf16le, utf8, type Bytes } from "./bytes";
import { CHECKSUMS, type Stream } from "./checksums";

interface Sph {
  memory: WebAssembly.Memory;
  in(): number;
  out(): number;
  init(i: number): void;
  update(i: number, n: number): void;
  close(i: number): void;
}
const compiled = () => (module ??= new WebAssembly.Module(unb64(SPH_WASM)));
let module: WebAssembly.Module | undefined;
/** sphlib keeps one static state per algorithm, so streams of the same algorithm each get an instance of their own. */
const pool: { w: Sph; busy: Set<number> }[] = [];
const claim = (i: number) => {
  let slot = pool.find((p) => !p.busy.has(i));
  if (!slot) pool.push((slot = { w: new WebAssembly.Instance(compiled()).exports as unknown as Sph, busy: new Set() }));
  slot.busy.add(i);
  return slot;
};

const fromSph = (i: number, bytes: number) => (): Stream => {
  const { w, busy } = claim(i);
  w.init(i);
  return {
    update(b) {
      const mem = new Uint8Array(w.memory.buffer);
      for (let o = 0; o < b.length; o += 65536) {
        const part = b.subarray(o, o + 65536);
        mem.set(part, w.in());
        w.update(i, part.length);
      }
    },
    digest() {
      w.close(i);
      busy.delete(i);
      return new Uint8Array(w.memory.buffer, w.out(), bytes).slice();
    },
  };
};

const whole = (fn: (b: Bytes) => Uint8Array) => (): Stream => {
  const parts: Uint8Array[] = [];
  return { update: (b) => { parts.push(b.slice()); }, digest: () => fn(concat(...parts)) };
};
const fromClassic = (make: () => { update(s: string): void; finalize(): string }) => whole((b) => {
  const h = make();
  h.update(latin1(b));
  return fromLatin1(h.finalize());
});
const truncate = (make: () => Stream, from: number, to: number) => (): Stream => {
  const h = make();
  return { update: (b) => { h.update(b); }, digest: () => h.digest().slice(from, to) };
};

const S: Record<string, () => Stream> = {
  ...CHECKSUMS,
  ...Object.fromEntries(SPH_ALGOS.map(([id, n], i) => [id, fromSph(i, n)])),
  md5: () => md5.create(),
  sha1: () => sha1.create(),
  ripemd160: () => ripemd160.create(),
  sha224: () => sha224.create(), sha256: () => sha256.create(), sha384: () => sha384.create(), sha512: () => sha512.create(),
  sha512_224: () => sha512_224.create(), sha512_256: () => sha512_256.create(),
  sha3_224: () => s3.sha3_224.create(), sha3_256: () => s3.sha3_256.create(), sha3_384: () => s3.sha3_384.create(), sha3_512: () => s3.sha3_512.create(),
  keccak_224: () => s3.keccak_224.create(), keccak_256: () => s3.keccak_256.create(), keccak_384: () => s3.keccak_384.create(), keccak_512: () => s3.keccak_512.create(),
  shake128: () => s3.shake128.create({ dkLen: 32 }), shake256: () => s3.shake256.create({ dkLen: 64 }),
  turboshake128: () => turboshake128.create({ dkLen: 32 }), turboshake256: () => turboshake256.create({ dkLen: 64 }), kt128: () => kt128.create({ dkLen: 32 }),
  blake2b512: () => blake2b.create({ dkLen: 64 }), blake2b384: () => blake2b.create({ dkLen: 48 }), blake2b256: () => blake2b.create({ dkLen: 32 }), blake2b160: () => blake2b.create({ dkLen: 20 }),
  blake2s256: () => blake2s.create({ dkLen: 32 }), blake2s128: () => blake2s.create({ dkLen: 16 }), blake3: () => blake3.create({}),
  ripemd256: fromClassic(() => new Ripemd({ length: 256 })), ripemd320: fromClassic(() => new Ripemd({ length: 320 })),
  has160: fromClassic(() => new Has160()), sm3: fromClassic(() => new Sm3()),
  snefru128: fromClassic(() => new Snefru({ length: 128 })), snefru256: fromClassic(() => new Snefru({ length: 256 })),
  streebog256: () => new Streebog256(), streebog512: () => new Streebog512(),
  gost94: whole((b) => gost341194(b, sboxes.ID_GOSTR_3411_94_TEST_PARAM_SET)), gost94cp: whole((b) => gost341194(b, sboxes.ID_GOSTR_3411_94_CRYPTOPRO_PARAM_SET)),
  kupyna256: whole((b) => kupyna256(b)), kupyna384: whole((b) => kupyna384(b)), kupyna512: whole((b) => kupyna512(b)),
  sha256d: whole((b) => sha256(sha256(b))),
};
S.md5half = truncate(S.md5, 0, 8);
S.md5mid = truncate(S.md5, 4, 12);
S.tiger128 = truncate(S.tiger, 0, 16);
S.tiger160 = truncate(S.tiger, 0, 20);
S.ntlm = whole((b) => digest("md4", utf16le(fromUtf8(b))));

export const stream = (id: string): Stream => {
  const make = S[id];
  if (!make) throw new Error(`Unknown algorithm: ${id}`);
  return make();
};
export const digest = (id: string, data: Uint8Array | string): Uint8Array => {
  const h = stream(id);
  h.update(typeof data === "string" ? utf8(data) : data);
  return h.digest();
};
export const hmac = (id: string, key: Uint8Array, data: Uint8Array): Uint8Array => {
  const { block } = algo(id);
  if (!block) throw new Error(`HMAC is not defined for ${algo(id).name}.`);
  const k = new Uint8Array(block);
  k.set(key.length > block ? digest(id, key) : key);
  return digest(id, concat(k.map((x) => x ^ 0x5c), digest(id, concat(k.map((x) => x ^ 0x36), data))));
};
