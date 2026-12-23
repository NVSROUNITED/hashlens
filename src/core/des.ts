/** Bit-level DES, needed for LM hashes and the salted variant behind traditional Unix crypt. */
const IP = [58,50,42,34,26,18,10,2,60,52,44,36,28,20,12,4,62,54,46,38,30,22,14,6,64,56,48,40,32,24,16,8,57,49,41,33,25,17,9,1,59,51,43,35,27,19,11,3,61,53,45,37,29,21,13,5,63,55,47,39,31,23,15,7];
const FP = [40,8,48,16,56,24,64,32,39,7,47,15,55,23,63,31,38,6,46,14,54,22,62,30,37,5,45,13,53,21,61,29,36,4,44,12,52,20,60,28,35,3,43,11,51,19,59,27,34,2,42,10,50,18,58,26,33,1,41,9,49,17,57,25];
const E = [32,1,2,3,4,5,4,5,6,7,8,9,8,9,10,11,12,13,12,13,14,15,16,17,16,17,18,19,20,21,20,21,22,23,24,25,24,25,26,27,28,29,28,29,30,31,32,1];
const P = [16,7,20,21,29,12,28,17,1,15,23,26,5,18,31,10,2,8,24,14,32,27,3,9,19,13,30,6,22,11,4,25];
const PC1 = [57,49,41,33,25,17,9,1,58,50,42,34,26,18,10,2,59,51,43,35,27,19,11,3,60,52,44,36,63,55,47,39,31,23,15,7,62,54,46,38,30,22,14,6,61,53,45,37,29,21,13,5,28,20,12,4];
const PC2 = [14,17,11,24,1,5,3,28,15,6,21,10,23,19,12,4,26,8,16,7,27,20,13,2,41,52,31,37,47,55,30,40,51,45,33,48,44,49,39,56,34,53,46,42,50,36,29,32];
const SHIFTS = [1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1];
const SBOX = [
  "e4d12fb83a6c5907 0f74e2d1a6cb9538 41e8d62bfc973a50 fc8249175b3ea06d",
  "f18e6b34972dc05a 3d47f28ec01a69b5 0e7ba4d158c6932f d8a13f42b67c05e9",
  "a09e63f51dc7b428 d709346a285ecbf1 d6498f30b12c5ae7 1ad069874fe3b52c",
  "7de3069a1285bc4f d8b56f03472c1ae9 a690cb7df13e5284 3f06a1d8945bc72e",
  "2c417ab6853fd0e9 eb2c47d150fa3986 421bad78f9c5630e b8c71e2d6f09a453",
  "c1af92680d34e75b af427c9561de0b38 9ef528c3704a1db6 432c95fabe17608d",
  "4b2ef08d3c975a61 d0b7491ae35c2f86 14bdc37eaf680592 6bd814a7950fe23c",
  "d2846fb1a93e50c7 1fd8a374c56b0e92 7b419ce206adf358 21e74a8dfc90356b",
].map((s) => s.split(" ").map((r) => Array.from(r, (c) => parseInt(c, 16))));

const bits = (b: Uint8Array) => Array.from({ length: b.length * 8 }, (_, i) => (b[i >> 3] >> (7 - (i & 7))) & 1);
const pack = (a: number[]) => Uint8Array.from({ length: a.length / 8 }, (_, i) => a.slice(i * 8, i * 8 + 8).reduce((v, x) => (v << 1) | x, 0));

/** Encrypt one block `count` times in a row. `salt` swaps halves of the E table, as Unix crypt does. */
export const desEncrypt = (key: Uint8Array, block: Uint8Array, salt = 0, count = 1) => {
  const cd = PC1.map((p) => bits(key)[p - 1]);
  let c = cd.slice(0, 28), d = cd.slice(28);
  const keys = SHIFTS.map((s) => {
    c = [...c.slice(s), ...c.slice(0, s)];
    d = [...d.slice(s), ...d.slice(0, s)];
    const all = [...c, ...d];
    return Uint8Array.from(PC2, (p) => all[p - 1]);
  });
  const e = E.map((x) => x - 1);
  for (let i = 0; i < 24; i++) if ((salt >> i) & 1) [e[i], e[i + 24]] = [e[i + 24], e[i]];
  const start = bits(block);
  let l = Uint8Array.from(IP.slice(0, 32), (p) => start[p - 1]);
  let r = Uint8Array.from(IP.slice(32), (p) => start[p - 1]);
  const out = new Uint8Array(32);
  for (let n = 0; n < count; n++) {
    for (const k of keys) {
      for (let s = 0; s < 8; s++) {
        const o = s * 6, x = (i: number) => r[e[o + i]] ^ k[o + i];
        const v = SBOX[s][(x(0) << 1) | x(5)][(x(1) << 3) | (x(2) << 2) | (x(3) << 1) | x(4)];
        for (let b = 0; b < 4; b++) out[s * 4 + b] = (v >> (3 - b)) & 1;
      }
      const next = new Uint8Array(32);
      for (let i = 0; i < 32; i++) next[i] = l[i] ^ out[P[i] - 1];
      l = r;
      r = next;
    }
    [l, r] = [r, l];
  }
  const pre = [...l, ...r];
  return pack(FP.map((p) => pre[p - 1]));
};
