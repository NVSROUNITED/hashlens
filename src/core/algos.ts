/** What each algorithm is. The code that computes them lives in digest.ts, which only the worker loads. */
export type Safety = "secure" | "weak" | "broken" | "checksum";
export interface Algo {
  id: string;
  name: string;
  group: string;
  bits: number;
  /** HMAC block size in bytes; 0 when HMAC does not apply. */
  block: number;
  safety: Safety;
  /** Pure JavaScript and slow: skipped for large files. */
  slow?: boolean;
}

const list: Algo[] = [];
const add = (group: string, safety: Safety, rows: [id: string, name: string, bits: number, block: number, extra?: Partial<Algo>][]) =>
  rows.forEach(([id, name, bits, block, extra]) => list.push({ id, name, group, bits, block, safety, ...extra }));

const slow = { slow: true };
add("MD family and NTLM", "broken", [
  ["md5", "MD5", 128, 64], ["md4", "MD4", 128, 64], ["md2", "MD2", 128, 16],
  ["ntlm", "NTLM", 128, 0, slow], ["md5half", "MD5, first 16 digits", 64, 0], ["md5mid", "MD5, middle 16 digits", 64, 0],
]);
add("SHA-1 and SHA-2", "secure", [
  ["sha0", "SHA-0", 160, 64, { safety: "broken" }], ["sha1", "SHA-1", 160, 64, { safety: "broken" }],
  ["sha224", "SHA-224", 224, 64], ["sha256", "SHA-256", 256, 64], ["sha384", "SHA-384", 384, 128], ["sha512", "SHA-512", 512, 128],
  ["sha512_224", "SHA-512/224", 224, 128], ["sha512_256", "SHA-512/256", 256, 128], ["sha256d", "SHA-256 twice (Bitcoin)", 256, 0],
]);
add("SHA-3 and Keccak", "secure", [
  ["sha3_224", "SHA3-224", 224, 144], ["sha3_256", "SHA3-256", 256, 136], ["sha3_384", "SHA3-384", 384, 104], ["sha3_512", "SHA3-512", 512, 72],
  ["keccak_224", "Keccak-224", 224, 144], ["keccak_256", "Keccak-256 (Ethereum)", 256, 136], ["keccak_384", "Keccak-384", 384, 104], ["keccak_512", "Keccak-512", 512, 72],
  ["shake128", "SHAKE128", 256, 0], ["shake256", "SHAKE256", 512, 0], ["turboshake128", "TurboSHAKE128", 256, 0], ["turboshake256", "TurboSHAKE256", 512, 0], ["kt128", "KangarooTwelve", 256, 0],
]);
add("BLAKE", "secure", [
  ["blake2b512", "BLAKE2b-512", 512, 128], ["blake2b384", "BLAKE2b-384", 384, 128], ["blake2b256", "BLAKE2b-256", 256, 128], ["blake2b160", "BLAKE2b-160", 160, 128],
  ["blake2s256", "BLAKE2s-256", 256, 64], ["blake2s128", "BLAKE2s-128", 128, 64], ["blake3", "BLAKE3", 256, 64],
  ["blake224", "BLAKE-224", 224, 64], ["blake256", "BLAKE-256", 256, 64], ["blake384", "BLAKE-384", 384, 128], ["blake512", "BLAKE-512", 512, 128],
]);
add("RIPEMD", "weak", [
  ["ripemd160", "RIPEMD-160", 160, 64, { safety: "secure" }], ["ripemd128", "RIPEMD-128", 128, 64],
  ["ripemd256", "RIPEMD-256", 256, 64, slow], ["ripemd320", "RIPEMD-320", 320, 64, slow], ["ripemd", "RIPEMD (original)", 128, 64, { safety: "broken" }],
]);
add("Whirlpool, Tiger and Snefru", "weak", [
  ["whirlpool", "Whirlpool", 512, 64, { safety: "secure" }], ["whirlpool0", "Whirlpool-0", 512, 64], ["whirlpool1", "Whirlpool-T", 512, 64],
  ["tiger", "Tiger-192", 192, 64], ["tiger160", "Tiger-160", 160, 64], ["tiger128", "Tiger-128", 128, 64], ["tiger2", "Tiger2", 192, 64],
  ["snefru128", "Snefru-128", 128, 48, { safety: "broken", ...slow }], ["snefru256", "Snefru-256", 256, 32, { safety: "broken", ...slow }],
  ["panama", "PANAMA", 256, 32, { safety: "broken" }], ["radiogatun32", "RadioGatún[32]", 256, 0], ["radiogatun64", "RadioGatún[64]", 256, 0],
]);
add("National standards", "secure", [
  ["sm3", "SM3 (China)", 256, 64, slow], ["streebog256", "Streebog-256 (GOST 2012)", 256, 64, slow], ["streebog512", "Streebog-512 (GOST 2012)", 512, 64, slow],
  ["gost94", "GOST R 34.11-94", 256, 32, { safety: "weak", ...slow }], ["gost94cp", "GOST R 34.11-94 CryptoPro", 256, 32, { safety: "weak", ...slow }],
  ["kupyna256", "Kupyna-256 (Ukraine)", 256, 64, slow], ["kupyna384", "Kupyna-384 (Ukraine)", 384, 128, slow], ["kupyna512", "Kupyna-512 (Ukraine)", 512, 128, slow],
  ["has160", "HAS-160 (Korea)", 160, 64, { safety: "weak", ...slow }],
]);
add("HAVAL", "broken", [128, 160, 192, 224, 256].flatMap((b) => [3, 4, 5].map((p) =>
  [`haval${b}_${p}`, `HAVAL-${b} (${p} passes)`, b, 128] as [string, string, number, number])));
const sha3c: [string, string, number, number][] = [
  ["skein", "Skein-512", 64, 64], ["groestl", "Grøstl", 64, 128], ["jh", "JH", 64, 64], ["bmw", "Blue Midnight Wish", 64, 128],
  ["cubehash", "CubeHash", 32, 32], ["echo", "ECHO", 192, 128], ["fugue", "Fugue", 4, 4], ["hamsi", "Hamsi", 4, 8],
  ["luffa", "Luffa", 32, 32], ["shabal", "Shabal", 64, 64], ["shavite", "SHAvite-3", 64, 128], ["simd", "SIMD", 64, 128],
];
add("SHA-3 competition", "secure", sha3c.flatMap(([id, name, s, b]) => [224, 256, 384, 512].map((n) => {
  const block = n < 384 ? s : b;
  // HMAC needs a block at least as large as the digest.
  return [`${id}${n}`, `${name}-${n}`, n, block * 8 >= n ? block : 0] as [string, string, number, number];
})));
add("CRC and checksums", "checksum", [
  ["crc32", "CRC-32", 32, 0], ["crc32c", "CRC-32C (Castagnoli)", 32, 0], ["crc32bzip2", "CRC-32/BZIP2", 32, 0], ["crc32mpeg2", "CRC-32/MPEG-2", 32, 0], ["crc32jam", "CRC-32/JAMCRC", 32, 0],
  ["crc64ecma", "CRC-64/ECMA", 64, 0, slow], ["crc64xz", "CRC-64/XZ", 64, 0, slow], ["crc64jones", "CRC-64/Jones (Redis)", 64, 0, slow], ["crc24", "CRC-24 (OpenPGP)", 24, 0],
  ["crc16arc", "CRC-16/ARC", 16, 0], ["crc16ccitt", "CRC-16/CCITT-FALSE", 16, 0], ["crc16xmodem", "CRC-16/XMODEM", 16, 0], ["crc16modbus", "CRC-16/MODBUS", 16, 0],
  ["crc16kermit", "CRC-16/KERMIT", 16, 0], ["crc16x25", "CRC-16/X-25", 16, 0], ["crc8", "CRC-8", 8, 0], ["crc8maxim", "CRC-8/MAXIM", 8, 0],
  ["adler32", "Adler-32", 32, 0], ["fletcher16", "Fletcher-16", 16, 0], ["sum32", "Byte sum (32-bit)", 32, 0], ["xor8", "XOR checksum", 8, 0],
]);
add("Fast non-cryptographic", "checksum", [
  ["xxh32", "xxHash32", 32, 0, slow], ["xxh64", "xxHash64", 64, 0, slow], ["murmur3", "MurmurHash3 (32-bit)", 32, 0, slow],
  ["fnv1a_32", "FNV-1a 32", 32, 0], ["fnv1a_64", "FNV-1a 64", 64, 0, slow], ["fnv1_32", "FNV-1 32", 32, 0], ["fnv1_64", "FNV-1 64", 64, 0, slow],
  ["djb2", "djb2", 32, 0], ["djb2a", "djb2a", 32, 0], ["sdbm", "sdbm", 32, 0], ["joaat", "Jenkins one-at-a-time", 32, 0], ["javahash", "Java String.hashCode", 32, 0, slow],
]);

export const ALGOS: readonly Algo[] = list;
export const GROUPS = [...new Set(list.map((a) => a.group))];
export const algo = (id: string) => list.find((a) => a.id === id)!;
/** Files above this size skip the algorithms marked slow. */
export const SLOW_LIMIT = 4 * 1024 * 1024;
