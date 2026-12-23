import type { Safety } from "./algos";

export interface CipherInfo {
  id: string;
  name: string;
  /** Allowed key sizes in bytes. */
  keys: number[];
  anyKey?: boolean;
  modes: { name: string; iv: number; auth?: boolean }[];
  safety: Safety;
  note: string;
}
const block = (iv: number) => [{ name: "CBC", iv }, { name: "CTR", iv }, { name: "CFB", iv }, { name: "OFB", iv }, { name: "ECB", iv: 0 }];

export const CIPHERS: CipherInfo[] = [
  { id: "aes", name: "AES", keys: [32, 24, 16], modes: [{ name: "GCM", iv: 12, auth: true }, { name: "GCM-SIV", iv: 12, auth: true }, ...block(16)], safety: "secure", note: "The standard choice. Prefer GCM, which also detects tampering." },
  { id: "chacha20", name: "ChaCha20", keys: [32], modes: [{ name: "Poly1305", iv: 12, auth: true }, { name: "Stream", iv: 12 }], safety: "secure", note: "Used in TLS, SSH and WireGuard. Fast on phones." },
  { id: "xchacha20", name: "XChaCha20", keys: [32], modes: [{ name: "Poly1305", iv: 24, auth: true }, { name: "Stream", iv: 24 }], safety: "secure", note: "ChaCha20 with a long nonce, safe to pick at random." },
  { id: "salsa20", name: "Salsa20", keys: [32, 16], modes: [{ name: "Stream", iv: 8 }], safety: "secure", note: "The predecessor of ChaCha20. No tamper protection." },
  { id: "xsalsa20", name: "XSalsa20", keys: [32], modes: [{ name: "Poly1305", iv: 24, auth: true }, { name: "Stream", iv: 24 }], safety: "secure", note: "What NaCl secretbox uses." },
  { id: "sm4", name: "SM4", keys: [16], modes: block(16), safety: "secure", note: "The Chinese national standard." },
  { id: "kuznyechik", name: "Kuznyechik", keys: [32], modes: block(16), safety: "secure", note: "GOST R 34.12-2015, 128-bit block." },
  { id: "magma", name: "Magma (GOST 28147-89)", keys: [32], modes: block(8), safety: "weak", note: "GOST with a 64-bit block. Keep messages short." },
  { id: "des3", name: "Triple DES", keys: [24, 16], modes: block(8), safety: "weak", note: "Retired by NIST at the end of 2023. For old data only." },
  { id: "blowfish", name: "Blowfish", keys: [16, 24, 32, 56], modes: block(8), safety: "weak", note: "64-bit block. For old data only." },
  { id: "xtea", name: "XTEA", keys: [16], modes: block(8), safety: "weak", note: "Tiny cipher found in firmware and games." },
  { id: "tea", name: "TEA", keys: [16], modes: block(8), safety: "broken", note: "Has equivalent keys. Use only to read old data." },
  { id: "des", name: "DES", keys: [8], modes: block(8), safety: "broken", note: "A 56-bit key can be searched in hours." },
  { id: "rc4", name: "RC4", keys: [16, 5, 32], anyKey: true, modes: [{ name: "Stream", iv: 0 }], safety: "broken", note: "Biased keystream. Banned from TLS since 2015." },
  { id: "rabbit", name: "Rabbit", keys: [16], modes: [{ name: "Stream", iv: 8 }], safety: "weak", note: "eSTREAM cipher, rarely used today." },
  { id: "xor", name: "Repeating XOR", keys: [4, 1, 8, 16], anyKey: true, modes: [{ name: "Stream", iv: 0 }], safety: "broken", note: "Obfuscation only. Often seen in malware and CTF puzzles." },
];
