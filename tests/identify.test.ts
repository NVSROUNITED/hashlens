import { describe, expect, it } from "vitest";
import { MODES } from "../src/core/catalog";
import { caesar, vigenere } from "../src/core/classical";
import { cipher } from "../src/core/ciphers";
import { b64, hex, utf8 } from "../src/core/bytes";
import { identify } from "../src/core/identify";

const top = (s: string) => identify(s).findings[0];
const names = (s: string) => identify(s).findings.map((f) => f.name);

describe("hashes", () => {
  it.each([
    ["5f4dcc3b5aa765d61d8327deb882cf99", "MD5"],
    ["8846F7EAEE8FB117AD06BDD830B7586C", "NTLM"],
    ["5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8", "SHA-1"],
    ["5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8", "SHA-256"],
    ["$2b$12$EixZaYVK1fsbw1ZfbX3OXePaWxn96p36WQoeG6Lruj3vjPGga31lW", "bcrypt $2*$, Blowfish (Unix)"],
    ["$1$38652870$DUjsu4TTlTsOe/xxZ05uf/", "md5crypt, MD5 (Unix), Cisco-IOS $1$ (MD5)"],
    ["$y$j9T$F5Jx5fExrKuPp53xLKQ..1$X3DX6M94c7o.9agCG9G317fhZg9SqC.5i5rd.RhAtQ7", "yescrypt"],
    ["31d6cfe0d16ae931b73c59d7e0c089c0", "NTLM and MD4 of an empty input"],
    ["*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19", "MySQL 4.1 and 5 password"],
    ["cbf43926", "CRC-32, Adler-32 or another 32-bit checksum"],
    ["Administrator:500:aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c:::", "Windows account dump (pwdump)"],
    ["admin::N46iSNekpT:08ca45b7d7ea58ee:88dcbe4446168966a153a0064958dac6:5c7830315c7830310000000000000b45c67103d07d7b95acd12ffa11230e0000000052920b85f78d013c31cdb3b92f5d765c783030", "NetNTLMv2"],
  ])("%s", (s, name) => expect(top(s).name).toBe(name));

  it("keeps the user name out of shadow lines", () => {
    const r = identify("root:$6$72820166$U4DVzpcYxgw7MVVDGGvB2/H5lRistD5.Ah4upwENR5UtffLR4X4SxSzfREv8z6wVl0jRFX40/KnYVvK4829kD1:18000:0:99999:7:::");
    expect(r.findings[0].mode?.mode).toBe(1800);
    expect(r.parts[0]).toMatchObject({ text: "root", label: "User" });
  });
  it("tells Kerberos etypes apart", () => {
    for (const m of [13100, 19600, 19700, 18200, 7500, 19900]) {
      const ex = MODES.find((x) => x.mode === m)!.example.replace(/<[hbt](\d+)>/g, (_, n) => "a1".repeat(+n / 2));
      expect(top(ex).mode?.mode).toBe(m);
    }
  });
  it("finds every hashcat example among the answers", () => {
    const missed = MODES.filter((m) => {
      if (!m.example || /<[hbt]\d+>/.test(m.example) || m.category === "Crypto wallet") return false;
      const r = identify(m.example);
      return !r.findings.some((f) => f.mode?.mode === m.mode) && !r.others.some((o) => o.mode === m.mode);
    }).map((m) => m.mode);
    // 8-character Dahua and letters-only OpenEdge values cannot be told from words; 27000 and 27100 share a layout with 5500 and 5600.
    expect(missed).toEqual([24900, 24901, 26200, 27000, 27100]);
  });
  it("the anatomy always adds up to the input", () => {
    for (const m of MODES) if (m.example) expect(identify(m.example).parts.map((p) => p.text).join("")).toBe(m.example);
  });
});

describe("everything else", () => {
  it.each([
    ["eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", "JSON Web Token (JWT)"],
    ["1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "Bitcoin address (P2PKH)"],
    ["0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", "Ethereum address"],
    ["550e8400-e29b-41d4-a716-446655440000", "UUID version 4"],
    ["U2FsdGVkX1+vupppZksvRf5pq5g5XjFRlipRkwB0K1Y=", "OpenSSL encrypted data (Base64)"],
    ["-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----", "RSA private key (PKCS#1)"],
    ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ me@host", "SSH public key (ed25519)"],
    ["0822455D0A16", "Cisco type 7 password"],
    ["H4sIAAAAAAAAA8tIzcnJBwCGphA2BQAAAA==", "gzip data"],
  ])("%s", (s, name) => expect(names(s)).toContain(name));

  it.each([
    ["SGVsbG8gd29ybGQ=", "Hello world"], ["68656c6c6f20776f726c64", "hello world"], ["U0dWc2JHOGdkMjl5YkdRPQ==", "Hello world"], [".... . .-.. .-.. --- / .-- --- .-. .-.. -..", "HELLO WORLD"],
    ["01001000 01101001", "Hi"], ["JBSWY3DPEBLW64TMMQ======", "Hello World"], ["hello%20world", "hello world"],
  ])("decodes %s", (s, out) => expect(top(s)).toMatchObject({ kind: "Encoding", output: out }));

  it("breaks simple ciphers", () => {
    const t = "The meeting has been moved to the old library and we should bring all of the papers with us, because the people there will want to know what we have found";
    expect(top(caesar(t, 5))).toMatchObject({ name: "Caesar cipher, shift 5", output: t });
    expect(top(vigenere(t, "ORANGE", false))).toMatchObject({ name: "Vigenère cipher, key ORANGE", output: t });
    expect(top(hex(utf8(t).map((x) => x ^ 0x5a)))).toMatchObject({ name: "XOR with the byte 0x5a", output: t });
  });
  it("spots ECB by its repeating blocks", () => {
    const ct = cipher("aes", "ECB", new Uint8Array(16).fill(7), new Uint8Array(), utf8("A".repeat(64)), true);
    expect(top(b64(ct)).name).toMatch(/ECB/);
  });
  it("does not invent answers for ordinary text", () => {
    for (const s of ["hunter2", "https://example.com/index.html", "John Smith", "42"]) expect(identify(s).findings).toEqual([]);
    expect(top("password").kind).toBe("Text");
  });
  it("survives anything", () => {
    for (const s of ["", " ", "$", "$$$", ":", "::::", "0x", "{", "eyJ.eyJ.", "\u0000", "💥".repeat(50), "=".repeat(99), "a".repeat(50000)]) expect(() => identify(s)).not.toThrow();
  });
});
