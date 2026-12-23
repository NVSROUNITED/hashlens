/** Recognise files and binary blobs by their first bytes. */
import { entropy, hex, latin1 } from "./bytes";

export interface Magic { name: string; kind: string; note?: string; encrypted?: boolean }

const TABLE: [prefix: string, name: string, kind: string, note?: string, encrypted?: boolean][] = [
  ["53616c7465645f5f", "OpenSSL encrypted data", "Ciphertext", "Starts with Salted__, then an 8-byte salt. Made by `openssl enc` with a passphrase.", true],
  ["4c554b53babe0001", "LUKS1 encrypted volume", "Encrypted file", "Linux disk encryption.", true],
  ["4c554b53babe0002", "LUKS2 encrypted volume", "Encrypted file", "Linux disk encryption, usually with Argon2id.", true],
  ["03d9a29a67fb4bb5", "KeePass 2 database (KDBX)", "Encrypted file", "Password database.", true],
  ["03d9a29a65fb4bb5", "KeePass 1 database (KDB)", "Encrypted file", "Password database.", true],
  ["6167652d656e6372797074696f6e2e6f72672f", "age encrypted file", "Encrypted file", "Modern file encryption with X25519 and ChaCha20-Poly1305.", true],
  ["50575333", "Password Safe v3 database", "Encrypted file", undefined, true],
  ["feedfeed", "Java KeyStore (JKS)", "Key file"], ["cececece", "Java KeyStore (JCEKS)", "Key file"],
  ["000000206674797068656963", "HEIC image", "File"],
  ["526172211a0700", "RAR 4 archive", "Archive"], ["526172211a070100", "RAR 5 archive", "Archive"],
  ["377abcaf271c", "7-Zip archive", "Archive", "May be encrypted with AES-256."],
  ["1f8b", "gzip data", "Archive"], ["fd377a585a00", "xz data", "Archive"], ["425a68", "bzip2 data", "Archive"], ["28b52ffd", "Zstandard data", "Archive"], ["04224d18", "LZ4 data", "Archive"],
  ["255044462d", "PDF document", "File"], ["89504e470d0a1a0a", "PNG image", "File"], ["ffd8ff", "JPEG image", "File"], ["474946383761", "GIF image", "File"], ["474946383961", "GIF image", "File"],
  ["d0cf11e0a1b11ae1", "Microsoft Office 97-2003 or encrypted Office file", "File", "Password-protected .docx and .xlsx files also use this container."],
  ["53514c69746520666f726d6174203300", "SQLite database", "File"], ["7f454c46", "ELF executable", "File"], ["cafebabe", "Java class or Mach-O file", "File"], ["cffaedfe", "Mach-O executable", "File"], ["4d5a", "Windows executable", "File"],
  ["72656766", "Windows registry hive", "File", "SAM and SYSTEM hives hold NTLM hashes."],
  ["d4c3b2a1", "pcap network capture", "File"], ["0a0d0d0a", "pcapng network capture", "File"], ["6f70656e7373682d6b65792d7631", "OpenSSH private key body", "Key file"],
];

export const magic = (b: Uint8Array): Magic | null => {
  const head = hex(b.slice(0, 24));
  if (head.startsWith("504b0304")) {
    const enc = !!(b[6] & 1);
    return { name: enc ? "ZIP archive with encrypted entries" : "ZIP archive", kind: enc ? "Encrypted file" : "Archive", encrypted: enc, note: enc ? "Traditional ZipCrypto or WinZip AES." : "Also the container for .docx, .xlsx, .jar and .apk." };
  }
  for (const [p, name, kind, note, encrypted] of TABLE) if (head.startsWith(p)) return { name, kind, note, encrypted };
  if (latin1(b.slice(3, 11)) === "-FVE-FS-") return { name: "BitLocker encrypted volume", kind: "Encrypted file", encrypted: true, note: "Windows disk encryption." };
  if (b[0] === 0x30 && b[1] === 0x82 && ((b[2] << 8) | b[3]) + 4 <= b.length + 8 && b.length > 32) return { name: "DER / ASN.1 structure", kind: "Key or certificate", note: "Used by X.509 certificates, PKCS#8 keys and PKCS#12 files." };
  if (b.length >= 24 && (b[0] === 0x85 || b[0] === 0x84) && b[3] === 3) return { name: "OpenPGP public-key encrypted message", kind: "Encrypted file", encrypted: true };
  if (b.length > 14 && b[0] === 0x8c && b[2] === 4) return { name: "OpenPGP passphrase-encrypted message", kind: "Encrypted file", encrypted: true, note: "Made by `gpg --symmetric`." };
  if (b.length > 4 && b[0] === 0x78 && [0x01, 0x5e, 0x9c, 0xda].includes(b[1])) return { name: "zlib data", kind: "Archive" };
  return null;
};

export const describeFile = (b: Uint8Array): Magic => {
  const m = magic(b);
  if (m) return m;
  const e = entropy(b.length > 1 << 20 ? b.slice(0, 1 << 20) : b);
  if (b.length >= 4096 && e > 7.98)
    return { name: "Unmarked high-entropy data", kind: "Ciphertext", encrypted: true, note: `${e.toFixed(3)} bits per byte with no known header. It is encrypted or compressed.${b.length % 512 === 0 ? " The size is a whole number of 512-byte sectors, as in VeraCrypt containers." : ""}` };
  return { name: "Unknown file type", kind: "File", note: `${e.toFixed(2)} bits of entropy per byte.` };
};
