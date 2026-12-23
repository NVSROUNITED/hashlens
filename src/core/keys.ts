/** Public-key tools on top of the browser's own WebCrypto. */
import { b64, concat, fromUtf8, unb64, utf8, type Bytes } from "./bytes";

export const KEY_TYPES = [
  { id: "rsa2048", name: "RSA 2048", note: "Works everywhere" }, { id: "rsa3072", name: "RSA 3072", note: "Stronger RSA" }, { id: "rsa4096", name: "RSA 4096", note: "Slow to create" },
  { id: "p256", name: "ECDSA P-256", note: "TLS and passkeys" }, { id: "p384", name: "ECDSA P-384", note: "Higher margin" }, { id: "p521", name: "ECDSA P-521", note: "Largest NIST curve" },
  { id: "ed25519", name: "Ed25519", note: "Best for SSH and signing" }, { id: "x25519", name: "X25519", note: "Key exchange" },
] as const;
export type KeyType = (typeof KEY_TYPES)[number]["id"];
export interface KeyPairText { type: KeyType; privatePem: string; publicPem: string; jwk: string; ssh?: string; fingerprint?: string }

const subtle = () => {
  if (!globalThis.crypto?.subtle) throw new Error("This browser only allows key tools on https:// pages or localhost.");
  return crypto.subtle;
};
const pem = (label: string, b: ArrayBuffer) => `-----BEGIN ${label}-----\n${b64(new Uint8Array(b)).match(/.{1,64}/g)!.join("\n")}\n-----END ${label}-----`;
const unpem = (s: string, want: "PRIVATE KEY" | "PUBLIC KEY") => {
  const m = s.match(/-----BEGIN ([A-Z ]+)-----([\s\S]+?)-----END/);
  if (!m) throw new Error(`Paste a PEM block that starts with -----BEGIN ${want}-----.`);
  if (m[1] !== want) throw new Error(`This is a "${m[1].toLowerCase()}" block, but "${want.toLowerCase()}" is needed here.`);
  return unb64(m[2]);
};
const CURVE = { p256: "P-256", p384: "P-384", p521: "P-521" } as const;
const field = (b: Uint8Array) => { const n = new Uint8Array(4); new DataView(n.buffer).setUint32(0, b.length); return concat(n, b); };
const mpint = (b: Uint8Array) => field(b[0] & 128 ? concat(new Uint8Array(1), b) : b);

const sshLine = (type: KeyType, j: JsonWebKey) => {
  if (type.startsWith("rsa")) return ["ssh-rsa", concat(field(utf8("ssh-rsa")), mpint(unb64(j.e!)), mpint(unb64(j.n!)))] as const;
  if (type === "ed25519") return ["ssh-ed25519", concat(field(utf8("ssh-ed25519")), field(unb64(j.x!)))] as const;
  if (type in CURVE) {
    const c = `nistp${type.slice(1)}`;
    return [`ecdsa-sha2-${c}`, concat(field(utf8(`ecdsa-sha2-${c}`)), field(utf8(c)), field(concat(new Uint8Array([4]), unb64(j.x!), unb64(j.y!))))] as const;
  }
};

export const generate = async (type: KeyType): Promise<KeyPairText> => {
  const s = subtle();
  let pair: CryptoKeyPair;
  try {
    pair = (await (type.startsWith("rsa")
      ? s.generateKey({ name: "RSA-PSS", modulusLength: +type.slice(3), publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign", "verify"])
      : type in CURVE ? s.generateKey({ name: "ECDSA", namedCurve: CURVE[type as "p256"] }, true, ["sign", "verify"])
      : type === "ed25519" ? s.generateKey("Ed25519", true, ["sign", "verify"]) : s.generateKey("X25519", true, ["deriveBits"]))) as CryptoKeyPair;
  } catch {
    throw new Error("This browser does not support this key type yet.");
  }
  const jwk = await s.exportKey("jwk", pair.privateKey), pub = await s.exportKey("jwk", pair.publicKey), line = sshLine(type, pub);
  return {
    type, privatePem: pem("PRIVATE KEY", await s.exportKey("pkcs8", pair.privateKey)), publicPem: pem("PUBLIC KEY", await s.exportKey("spki", pair.publicKey)), jwk: JSON.stringify(jwk, null, 2),
    ssh: line && `${line[0]} ${b64(line[1])}`,
    fingerprint: line && `SHA256:${b64(new Uint8Array(await s.digest("SHA-256", line[1]))).replace(/=+$/, "")}`,
  };
};

const SIGN = [
  { name: "RSA-PSS", hash: "SHA-256", saltLength: 32 }, { name: "ECDSA", namedCurve: "P-256", hash: "SHA-256" }, { name: "ECDSA", namedCurve: "P-384", hash: "SHA-384" },
  { name: "ECDSA", namedCurve: "P-521", hash: "SHA-512" }, { name: "Ed25519" },
];
/** A PEM block does not say what it is without parsing ASN.1, so let WebCrypto try each algorithm. */
const importKey = async (pemText: string, side: "private" | "public") => {
  const der = unpem(pemText, side === "private" ? "PRIVATE KEY" : "PUBLIC KEY");
  for (const a of SIGN) {
    try {
      return { a, key: await subtle().importKey(side === "private" ? "pkcs8" : "spki", der, a, false, [side === "private" ? "sign" : "verify"]) };
    } catch { /* try the next one */ }
  }
  throw new Error("This key cannot sign. Use an RSA, ECDSA or Ed25519 key.");
};
const label = (a: (typeof SIGN)[number]) => (a.hash ? `${a.name} with ${a.hash}` : a.name);
export const sign = async (priv: string, msg: string) => {
  const { a, key } = await importKey(priv, "private");
  return { with: label(a), signature: b64(new Uint8Array(await subtle().sign(a, key, utf8(msg)))) };
};
export const verify = async (pub: string, msg: string, sig: string) => {
  const { a, key } = await importKey(pub, "public");
  return { with: label(a), ok: await subtle().verify(a, key, unb64(sig), utf8(msg)) };
};

const oaep = (pemText: string, side: "private" | "public", der: Bytes) =>
  subtle().importKey(side === "private" ? "pkcs8" : "spki", der, { name: "RSA-OAEP", hash: "SHA-256" }, false, [side === "private" ? "decrypt" : "encrypt"]).catch(() => { throw new Error(`RSA encryption needs an RSA key.${/EC|X25519/.test(pemText) ? "" : " This key is of another type."}`); });
export const rsaEncrypt = async (pub: string, msg: string) => {
  const key = await oaep(pub, "public", unpem(pub, "PUBLIC KEY"));
  try {
    return b64(new Uint8Array(await subtle().encrypt("RSA-OAEP", key, utf8(msg))));
  } catch {
    throw new Error("The message is too long for this key. RSA-2048 holds 190 bytes; for more, encrypt the text under Encrypt and send its key with RSA.");
  }
};
export const rsaDecrypt = async (priv: string, ct: string) => {
  const key = await oaep(priv, "private", unpem(priv, "PRIVATE KEY"));
  try {
    return fromUtf8(new Uint8Array(await subtle().decrypt("RSA-OAEP", key, unb64(ct))));
  } catch {
    throw new Error("Could not decrypt. The message was made for another key, or it was changed.");
  }
};
