/** Pen-and-paper ciphers, plus the letter statistics used to recognise and break them. */
const A = 65;
const mod = (n: number, m = 26) => ((n % m) + m) % m;
const mapLetters = (s: string, f: (v: number, i: number) => number) => {
  let i = 0;
  return s.replace(/[a-z]/gi, (c) => {
    const base = c < "a" ? A : 97;
    return String.fromCharCode(base + mod(f(c.charCodeAt(0) - base, i++)));
  });
};
const letters = (s: string) => s.toUpperCase().replace(/[^A-Z]/g, "");
const inverse = (a: number) => { for (let i = 1; i < 26; i++) if (mod(a * i) === 1) return i; throw new Error("The first number must share no factor with 26: use 1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23 or 25."); };

export const caesar = (s: string, k: number) => mapLetters(s, (v) => v + k);
export const atbash = (s: string) => mapLetters(s, (v) => 25 - v);
export const vigenere = (s: string, key: string, decrypt: boolean) => {
  const k = letters(key);
  if (!k) throw new Error("The key needs at least one letter.");
  return mapLetters(s, (v, i) => v + (decrypt ? -1 : 1) * (k.charCodeAt(i % k.length) - A));
};
const beaufort = (s: string, key: string) => {
  const k = letters(key);
  if (!k) throw new Error("The key needs at least one letter.");
  return mapLetters(s, (v, i) => k.charCodeAt(i % k.length) - A - v);
};
const autokey = (s: string, key: string, decrypt: boolean) => {
  const k = Array.from(letters(key), (c) => c.charCodeAt(0) - A);
  if (!k.length) throw new Error("The key needs at least one letter.");
  return mapLetters(s, (v, i) => {
    const r = mod(decrypt ? v - k[i] : v + k[i]);
    k.push(decrypt ? r : v);
    return r;
  });
};
const affine = (s: string, key: string, decrypt: boolean) => {
  const [a, b] = (key.match(/-?\d+/g) ?? []).map(Number);
  if (a === undefined || b === undefined) throw new Error("Enter two numbers, such as 5, 8.");
  const inv = inverse(mod(a));
  return mapLetters(s, (v) => (decrypt ? inv * (v - b) : a * v + b));
};
const railOrder = (n: number, rails: number) => {
  const row = (i: number) => { const p = i % (2 * rails - 2); return Math.min(p, 2 * rails - 2 - p); };
  return Array.from({ length: n }, (_, i) => i).sort((x, y) => row(x) - row(y) || x - y);
};
const permute = (s: string, order: number[], decrypt: boolean) => {
  const c = [...s], out: string[] = [];
  order.forEach((from, to) => (decrypt ? (out[from] = c[to]) : (out[to] = c[from])));
  return out.join("");
};
const rail = (s: string, key: string, decrypt: boolean) => {
  const n = parseInt(key, 10);
  if (!(n >= 2 && n <= 50)) throw new Error("Rails must be between 2 and 50.");
  return permute(s, railOrder([...s].length, n), decrypt);
};
const columnar = (s: string, key: string, decrypt: boolean) => {
  const k = key.replace(/\s/g, "").toUpperCase();
  if (k.length < 2) throw new Error("The key needs at least two characters.");
  const cols = [...k].map((c, i) => [c, i] as const).sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] - b[1]));
  const n = [...s].length, order: number[] = [];
  for (const [, c] of cols) for (let i = c; i < n; i += k.length) order.push(i);
  return permute(s, order, decrypt);
};
const square = (key: string) => [...new Set((letters(key) + "ABCDEFGHIKLMNOPQRSTUVWXYZ").replace(/J/g, "I"))].join("");
const playfair = (s: string, key: string, decrypt: boolean) => {
  const q = square(key), d = decrypt ? 4 : 1;
  let t = letters(s).replace(/J/g, "I");
  if (!decrypt) {
    let o = "";
    for (let i = 0; i < t.length; ) {
      const a = t[i], b = t[i + 1];
      if (!b || a === b) (o += a + (a === "X" ? "Q" : "X")), i++;
      else (o += a + b), (i += 2);
    }
    t = o;
  } else if (t.length % 2) throw new Error("Playfair text has an even number of letters.");
  return (t.match(/../g) ?? []).map(([a, b]) => {
    const [i, j] = [q.indexOf(a), q.indexOf(b)], [r, c, u, v] = [(i / 5) | 0, i % 5, (j / 5) | 0, j % 5];
    if (r === u) return q[r * 5 + ((c + d) % 5)] + q[u * 5 + ((v + d) % 5)];
    if (c === v) return q[((r + d) % 5) * 5 + c] + q[((u + d) % 5) * 5 + v];
    return q[r * 5 + v] + q[u * 5 + c];
  }).join("");
};
const polybius = (s: string, key: string, decrypt: boolean) => {
  const q = square(key);
  if (decrypt) return (s.match(/[1-5]\s*[1-5]|\//g) ?? []).map((p) => (p === "/" ? " " : q[(+p[0] - 1) * 5 + +p[p.length - 1] - 1])).join("");
  return s.trim().split(/\s+/).map((w) => Array.from(letters(w).replace(/J/g, "I"), (c) => { const i = q.indexOf(c); return `${((i / 5) | 0) + 1}${(i % 5) + 1}`; }).join(" ")).join(" / ");
};
const bacon = (s: string, _: string, decrypt: boolean) =>
  decrypt
    ? (s.toUpperCase().replace(/[^AB]/g, "").match(/.{5}/g) ?? []).map((g) => String.fromCharCode(A + Math.min(25, parseInt(g.replace(/A/g, "0").replace(/B/g, "1"), 2)))).join("")
    : Array.from(letters(s), (c) => (c.charCodeAt(0) - A).toString(2).padStart(5, "0").replace(/0/g, "A").replace(/1/g, "B")).join(" ");
const substitution = (s: string, key: string, decrypt: boolean) => {
  const k = letters(key);
  if (k.length !== 26 || new Set(k).size !== 26) throw new Error("The key must be all 26 letters in a new order.");
  return mapLetters(s, (v) => (decrypt ? k.indexOf(String.fromCharCode(A + v)) : k.charCodeAt(v) - A));
};

export interface Classic {
  id: string;
  name: string;
  key?: { label: string; value: string; numeric?: boolean };
  run(s: string, key: string, decrypt: boolean): string;
}
export const CLASSICS: Classic[] = [
  { id: "caesar", name: "Caesar shift", key: { label: "Shift", value: "3", numeric: true }, run: (s, k, d) => { const n = parseInt(k, 10); if (Number.isNaN(n)) throw new Error("Enter a number to shift by."); return caesar(s, d ? -n : n); } },
  { id: "rot13", name: "ROT13", run: (s) => caesar(s, 13) },
  { id: "atbash", name: "Atbash", run: atbash },
  { id: "vigenere", name: "Vigenère", key: { label: "Keyword", value: "LEMON" }, run: vigenere },
  { id: "beaufort", name: "Beaufort", key: { label: "Keyword", value: "LEMON" }, run: beaufort },
  { id: "autokey", name: "Autokey", key: { label: "Keyword", value: "LEMON" }, run: autokey },
  { id: "affine", name: "Affine", key: { label: "a, b", value: "5, 8" }, run: affine },
  { id: "substitution", name: "Substitution alphabet", key: { label: "Alphabet", value: "QWERTYUIOPASDFGHJKLZXCVBNM" }, run: substitution },
  { id: "playfair", name: "Playfair", key: { label: "Keyword", value: "MONARCHY" }, run: playfair },
  { id: "polybius", name: "Polybius square", key: { label: "Keyword (optional)", value: "" }, run: polybius },
  { id: "rail", name: "Rail fence", key: { label: "Rails", value: "3", numeric: true }, run: rail },
  { id: "columnar", name: "Columnar transposition", key: { label: "Keyword", value: "ZEBRAS" }, run: columnar },
  { id: "bacon", name: "Bacon", run: bacon },
];

// English letter frequencies, percent.
const ENGLISH = [8.17, 1.49, 2.78, 4.25, 12.7, 2.23, 2.02, 6.09, 6.97, 0.15, 0.77, 4.03, 2.41, 6.75, 7.51, 1.93, 0.1, 5.99, 6.33, 9.06, 2.76, 0.98, 2.36, 0.15, 1.97, 0.07];
const COMMON = new Set("THE OF AND TO IN IS IT YOU THAT HE WAS FOR ON ARE WITH AS HIS THEY BE AT ONE HAVE THIS FROM OR HAD BY HOT WORD BUT WHAT SOME WE CAN OUT OTHER WERE ALL THERE WHEN UP USE YOUR HOW SAID AN EACH SHE WHICH DO THEIR TIME IF WILL WAY ABOUT MANY THEN THEM WRITE WOULD LIKE SO THESE HER LONG MAKE THING SEE HIM TWO HAS LOOK MORE DAY COULD GO COME DID NUMBER SOUND NO MOST PEOPLE MY OVER KNOW WATER THAN CALL FIRST WHO MAY DOWN SIDE BEEN NOW FIND ANY NEW WORK PART TAKE GET PLACE MADE LIVE WHERE AFTER BACK LITTLE ONLY ROUND MAN YEAR CAME SHOW EVERY GOOD ME GIVE OUR UNDER NAME VERY THROUGH JUST FORM SENTENCE GREAT THINK SAY HELP LOW LINE HELLO WORLD SECRET MESSAGE KEY FLAG ATTACK DAWN QUICK BROWN FOX JUMPS LAZY DOG MEET PASSWORD TEXT CODE CIPHER HASH I A NOT".split(" "));

const counts = (s: string) => {
  const n = Array<number>(26).fill(0);
  for (const c of letters(s)) n[c.charCodeAt(0) - A]++;
  return n;
};
/** Chance that two letters picked at random are equal: about 0.067 in English and 0.038 in random text. */
export const coincidence = (s: string) => {
  const c = counts(s), n = c.reduce((a, b) => a + b, 0);
  return n < 2 ? 0 : c.reduce((a, x) => a + x * (x - 1), 0) / (n * (n - 1));
};
export const chi2 = (s: string) => {
  const c = counts(s), n = c.reduce((a, b) => a + b, 0) || 1;
  return c.reduce((a, x, i) => a + (x - (n * ENGLISH[i]) / 100) ** 2 / ((n * ENGLISH[i]) / 100), 0) / n;
};
/** Share of the letters that sit in common English words, 0 to 1. */
export const wordScore = (s: string) => {
  const w = s.toUpperCase().replace(/['’]/g, "").match(/[A-Z]+/g) ?? [], all = w.join("").length;
  return all ? w.filter((x) => COMMON.has(x)).join("").length / all : 0;
};
export const englishness = (s: string) => wordScore(s) * 2 - Math.min(2, chi2(s));

export const crackCaesar = (s: string) =>
  Array.from({ length: 26 }, (_, k) => ({ shift: k, text: caesar(s, -k) })).map((x) => ({ ...x, score: englishness(x.text) })).sort((a, b) => b.score - a.score);

/** Find a Vigenère key by treating every key position as its own Caesar cipher. */
export const crackVigenere = (s: string, max = 16) => {
  const t = letters(s);
  let best: { key: string; text: string; score: number } | null = null;
  for (let n = 2; n <= Math.min(max, Math.floor(t.length / 8)); n++) {
    const columns = Array.from({ length: n }, (_, i) => [...t].filter((_, j) => j % n === i).join(""));
    const ic = columns.reduce((a, c) => a + coincidence(c), 0) / n;
    if (ic < 0.052) continue;
    const key = columns.map((c) => {
      let shift = 0, low = Infinity;
      for (let k = 0; k < 26; k++) { const x = chi2(caesar(c, -k)); if (x < low) (low = x), (shift = k); }
      return String.fromCharCode(A + shift);
    }).join("");
    if (new Set(key).size === 1) continue;
    const text = vigenere(s, key, true), score = englishness(text) - n * 0.01;
    if (!best || score > best.score + 0.03) best = { key, text, score };
  }
  return best;
};
