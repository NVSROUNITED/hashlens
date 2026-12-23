/** hashcat's format list, and matching a string against it by shape. */
import type { Safety } from "./algos";
import rows from "../data/hashcat.json";

export interface Mode {
  mode: number;
  name: string;
  category: string;
  example: string;
  /** hashcat 7 number: the same as `mode` unless it was renumbered, null when the format is new in hashcat 8. */
  old: number | null;
  john?: string;
  safety?: Safety;
}

const JOHN: Record<number, string> = {
  0: "raw-md5", 900: "raw-md4", 1000: "nt", 3000: "lm", 100: "raw-sha1", 1300: "raw-sha224", 1400: "raw-sha256", 10800: "raw-sha384", 1700: "raw-sha512",
  6000: "ripemd-160", 6100: "whirlpool", 17400: "raw-sha3", 17800: "raw-keccak-256", 17600: "raw-sha3", 18000: "raw-keccak", 600: "raw-blake2", 6900: "gost",
  500: "md5crypt", 1600: "md5crypt-long", 7400: "sha256crypt", 1800: "sha512crypt", 3200: "bcrypt", 1500: "descrypt", 12400: "bsdicrypt", 400: "phpass", 40020: "drupal7",
  1100: "mscash", 2100: "mscash2", 5500: "netntlm", 5600: "netntlmv2", 13100: "krb5tgs", 18200: "krb5asrep", 7500: "krb5pa-md5", 19700: "krb5tgs-aes256",
  200: "mysql", 300: "mysql-sha1", 12: "dynamic_1034", 131: "mssql", 132: "mssql05", 1731: "mssql12", 3100: "oracle", 112: "oracle11", 40036: "oracle12c", 8000: "sybasease",
  101: "nsldap", 111: "salted-sha1", 1411: "ssha256", 1711: "ssha512", 40022: "django", 124: "django-sha1", 5700: "cisco4", 40021: "cisco8", 9300: "cisco9", 2400: "pix-md5", 2410: "asa-md5",
  13400: "keepass", 11600: "7z", 12500: "rar", 13000: "rar5", 13600: "zip", 17200: "pkzip", 9400: "office", 9500: "office", 9600: "office", 9700: "oldoffice", 10500: "pdf", 10700: "pdf",
  2500: "wpapsk", 22000: "wpapsk", 16500: "hmac-sha256", 40019: "grub", 16900: "ansible", 11300: "bitcoin", 15700: "ethereum", 15600: "ethereum", 34000: "argon2", 8900: "scrypt", 22921: "ssh", 22931: "ssh",
  8600: "lotus5", 8700: "dominosec", 6300: "aix-smd5", 40042: "pbkdf2-hmac-sha512", 40043: "pbkdf2-hmac-sha256", 2811: "mybb", 2611: "vbulletin", 122: "xsha", 1722: "xsha512", 40018: "xsha512",
};
const SAFETY: [Safety, number[]][] = [
  ["broken", [0, 10, 11, 12, 20, 21, 70, 100, 101, 110, 111, 112, 120, 122, 124, 131, 132, 200, 300, 500, 900, 1000, 1100, 1500, 1600, 2400, 2410, 2600, 2611, 2711, 2811, 3000, 3100, 5500, 5700, 6300, 12400, 40084, 40085]],
  ["weak", [400, 1410, 1420, 1411, 1711, 1710, 1720, 1731, 2100, 5600, 7500, 13100, 18200, 9700, 9800, 10400, 40020, 17200]],
  ["secure", [600, 1300, 1400, 1700, 1800, 3200, 6000, 6100, 7400, 8900, 9300, 10800, 17300, 17400, 17500, 17600, 17800, 31100, 11700, 11800, 34000, 35500, 40019, 40021, 40022, 40042, 40043, 40055, 40018]],
];
const safetyOf = new Map(SAFETY.flatMap(([s, m]) => m.map((x) => [x, s] as const)));

const tidy = (s: string) => s.replace(/\bSHA2-/g, "SHA-").replace(/^SHA1$/, "SHA-1");
export const MODES: Mode[] = (rows as [number, string, string, string, number?][]).map(([mode, name, category, example, old]) => ({
  mode, name: tidy(name), category, example, old: old === undefined ? mode : old || null, john: JOHN[mode], safety: safetyOf.get(mode),
}));
const byMode = new Map(MODES.map((m) => [m.mode, m]));
export const modeInfo = (m: number) => byMode.get(m);

/** Most common first. Used to order formats that look identical. */
const POPULAR = [0, 1000, 100, 1400, 1700, 1800, 3200, 500, 7400, 300, 900, 3000, 1500, 400, 5600, 5500, 13100, 18200, 22000, 1100, 2100, 10, 20, 110, 120, 1410, 1420, 1710, 1720, 2611, 2711, 2811, 11, 12, 21, 112,
  17400, 17800, 1300, 10800, 17600, 6000, 6100, 50, 60, 150, 160, 1450, 1460, 1750, 1760, 9600, 9500, 9400, 10500, 10700, 17200, 17210, 17225, 200, 3100, 16500, 11300, 15700, 31100, 11700, 11800, 34000, 1722, 122, 4521, 2400, 5700, 11500, 27900, 17300, 17500, 18000, 17700, 17900, 40084, 40085, 40086, 40089, 600];
const rank = new Map(POPULAR.map((m, i) => [m, i]));
export const isPopular = (m: number) => rank.has(m);
const popularity = (m: number) => rank.get(m) ?? 1000 + (m >= 40000 ? 1 : 0);

interface Seg { len: number; kind: "h" | "d" | "b" | "t"; text: string }
interface Shape { seps: string; segs: Seg[] }
const SEP = /[$*:#|]/;
const kindOf = (t: string): Seg["kind"] => (/^\d+$/.test(t) ? "d" : /^[0-9a-f]+$/i.test(t) ? "h" : /^[A-Za-z0-9+/=._-]*$/.test(t) ? "b" : "t");
const shape = (s: string): Shape => {
  const segs: Seg[] = [];
  let seps = "", cur = "";
  const push = () => {
    const m = cur.match(/^<([hbt])(\d+)>$/);
    segs.push(m ? { kind: m[1] as Seg["kind"], len: +m[2], text: "" } : { kind: kindOf(cur), len: cur.length, text: cur });
    cur = "";
  };
  for (const c of s) if (SEP.test(c)) (seps += c), push(); else cur += c;
  push();
  return { seps, segs };
};

/** The fixed text a format starts with, if it has any. */
const signature = (ex: string) =>
  ex.match(/^\$[A-Za-z][^$*]*[$*]/)?.[0] ?? ex.match(/^\$\d\w?\$/)?.[0] ?? ex.match(/^\$\/?\w+\$?/)?.[0] ?? ex.match(/^\{[\w+-]+[,}]/)?.[0] ?? ex.match(/^0x(?:0[123]00|c007)/)?.[0] ??
  ex.match(/^@[a-zA-Z]@/)?.[0] ?? ex.match(/^(?:grub\.pbkdf2\.sha512\.|pbkdf2\(|P!|v1;PPH1_MD4,|\(H|\(G|AK1|SH2|HASHCAT\*|mojolicious=|uncrypt>|ETERNL:|S:"Config Passphrase"=)/)?.[0] ??
  (/^[0-9a-f]+[:$*]/i.test(ex) ? undefined : ex.match(/^[A-Za-z][A-Za-z0-9_-]{2,}[$*:](?=.*[$*:])/)?.[0]);

interface Entry { m: Mode; sig?: string; shape: Shape }
let entries: Entry[] | undefined;
const load = () => (entries ??= MODES.filter((m) => m.example && !/^(2850|3090)\d$/.test(String(m.mode))).map((m) => {
  let sig = signature(m.example);
  if ([5500, 5600, 27000, 27100, 40056, 16500, 40083, 36000, 36001].includes(m.mode)) sig = undefined;
  if (m.mode === 3200) sig = "$2";
  return { m, sig, shape: shape(m.example) };
}));

/** Letters, digits and both cases: what a random Base64-like token has and a plain word does not. */
const mixed = (s: string) => /[a-z]/.test(s) && /[A-Z]/.test(s) && /[\d./+=]/.test(s);

const compare = (a: Shape, b: Shape, skip: number) => {
  let score = a.seps === b.seps ? 4 : a.segs.length === b.segs.length ? 2 : 0;
  const n = Math.min(a.segs.length, b.segs.length);
  for (let i = 0; i < n; i++) {
    const x = a.segs[i], y = b.segs[i], early = i <= skip + 2 ? 3 : 1;
    if (y.text && y.len <= 6 && x.text === y.text) score += y.len ? early : 0.2;
    else if (y.text && y.len <= 3 && x.len <= 3) score -= early;
    else if (x.len >= 16 && y.len >= 16) score += x.len === y.len ? 2 : 0;
  }
  return score;
};

export interface ModeMatch { mode: Mode; exact: boolean }

export const matchModes = (s: string): ModeMatch[] => {
  const sh = shape(s), first = sh.segs[0];
  const signed = load().filter((e) => e.sig && s.toLowerCase().startsWith(e.sig.toLowerCase()) && (e.sig[0] !== "$" || s.startsWith(e.sig)));
  if (signed.length) {
    const skip = (signed[0].sig!.match(/[$*:]/g) ?? []).length;
    const ranked = signed.map((e) => ({ e, // Every bcrypt variant looks the same, so only how common it is can order them.
      score: s.startsWith("$2") ? (e.m.mode === 3200 ? 3 : 1) : compare(sh, e.shape, skip) + e.sig!.length })).sort((a, b) => b.score - a.score || popularity(a.e.m.mode) - popularity(b.e.m.mode) || a.e.m.mode - b.e.m.mode);
    const top = ranked[0].score;
    return ranked.filter((x) => x.score >= top - 2.5).map((x) => ({ mode: x.e.m, exact: true }));
  }
  return load().filter(({ m, sig, shape: ex }) => {
    if (sig || ex.segs.length !== sh.segs.length || ex.seps !== sh.seps) return false;
    if (m.mode === 5500 || m.mode === 5600 || m.mode === 27000 || m.mode === 27100) return false; // identify.ts has a rule for these
    const f = ex.segs[0], hexy = (k: string) => k === "h" || k === "d";
    if (f.len !== first.len) return false;
    if (hexy(f.kind) !== hexy(first.kind) && !(m.mode === 1500 || m.mode === 16000)) return false;
    if (!hexy(first.kind) && (!mixed(first.text) || first.kind === "t")) return false;
    if (f.text.endsWith("=") !== first.text.endsWith("=")) return false;
    // Later fields: long hex in the example has to be hex of the same length here.
    return ex.segs.every((y, i) => i === 0 || (y.kind === "h" && y.len >= 32 ? hexy(sh.segs[i].kind) && sh.segs[i].len === y.len : sh.segs[i].len > 0 === y.len > 0));
  }).sort((a, b) => popularity(a.m.mode) - popularity(b.m.mode) || a.m.mode - b.m.mode).map((e) => ({ mode: e.m, exact: false }));
};
