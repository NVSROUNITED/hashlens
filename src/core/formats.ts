/** Password hash formats as the interface lists them. */
import type { Safety } from "./algos";

export interface FormatInfo {
  name: string;
  group: string;
  safety: Safety;
  hashcat?: number;
  uses?: ("user" | "salt" | "memory")[];
  cost?: { label: string; value: number; min: number; max: number };
}
const def = <T extends Record<string, FormatInfo>>(x: T) => x;

export const FORMAT_INFO = def({
  ntlm: { name: "NTLM", group: "Windows", safety: "broken", hashcat: 1000 },
  lm: { name: "LM (LAN Manager)", group: "Windows", safety: "broken", hashcat: 3000 },
  pwdump: { name: "pwdump line (LM and NTLM)", group: "Windows", safety: "broken", hashcat: 1000, uses: ["user"] },
  dcc: { name: "MS Cache v1 (DCC)", group: "Windows", safety: "broken", hashcat: 1100, uses: ["user"] },
  dcc2: { name: "MS Cache v2 (DCC2)", group: "Windows", safety: "weak", hashcat: 2100, uses: ["user"], cost: { label: "Iterations", value: 10240, min: 1024, max: 100000 } },
  argon2id: { name: "Argon2id", group: "Modern", safety: "secure", hashcat: 34000, uses: ["salt", "memory"], cost: { label: "Passes", value: 2, min: 1, max: 10 } },
  bcrypt: { name: "bcrypt", group: "Modern", safety: "secure", hashcat: 3200, cost: { label: "Cost", value: 10, min: 4, max: 14 } },
  scrypt: { name: "scrypt", group: "Modern", safety: "secure", uses: ["salt"], cost: { label: "log2 N", value: 14, min: 10, max: 17 } },
  pbkdf2: { name: "PBKDF2-SHA512", group: "Modern", safety: "secure", hashcat: 40042, uses: ["salt"], cost: { label: "Iterations", value: 210000, min: 1000, max: 1000000 } },
  sha512crypt: { name: "sha512crypt ($6$)", group: "Linux and Unix", safety: "secure", hashcat: 1800, uses: ["salt"], cost: { label: "Rounds", value: 5000, min: 1000, max: 200000 } },
  sha256crypt: { name: "sha256crypt ($5$)", group: "Linux and Unix", safety: "secure", hashcat: 7400, uses: ["salt"], cost: { label: "Rounds", value: 5000, min: 1000, max: 200000 } },
  md5crypt: { name: "md5crypt ($1$)", group: "Linux and Unix", safety: "broken", hashcat: 500, uses: ["salt"] },
  descrypt: { name: "DES crypt", group: "Linux and Unix", safety: "broken", hashcat: 1500, uses: ["salt"] },
  grub2: { name: "GRUB 2", group: "Linux and Unix", safety: "secure", hashcat: 40019, uses: ["salt"], cost: { label: "Iterations", value: 10000, min: 1000, max: 500000 } },
  apr1: { name: "Apache htpasswd ($apr1$)", group: "Web", safety: "broken", hashcat: 1600, uses: ["salt"] },
  wordpress: { name: "WordPress 6.8+ ($wp$)", group: "Web", safety: "secure", hashcat: 35500, cost: { label: "Cost", value: 10, min: 4, max: 14 } },
  phpass: { name: "WordPress and phpBB (phpass)", group: "Web", safety: "weak", hashcat: 400, cost: { label: "log2 rounds", value: 13, min: 7, max: 16 } },
  drupal7: { name: "Drupal 7 ($S$)", group: "Web", safety: "weak", hashcat: 40020, cost: { label: "log2 rounds", value: 15, min: 7, max: 17 } },
  django: { name: "Django PBKDF2-SHA256", group: "Web", safety: "secure", hashcat: 40022, uses: ["salt"], cost: { label: "Iterations", value: 600000, min: 1000, max: 1500000 } },
  mysql41: { name: "MySQL 4.1 and 5", group: "Databases", safety: "broken", hashcat: 300 },
  mysql323: { name: "MySQL 3.23", group: "Databases", safety: "broken", hashcat: 200 },
  postgres: { name: "PostgreSQL MD5", group: "Databases", safety: "broken", hashcat: 12, uses: ["user"] },
  scram: { name: "PostgreSQL SCRAM-SHA-256", group: "Databases", safety: "secure", hashcat: 40055, uses: ["salt"], cost: { label: "Iterations", value: 4096, min: 4096, max: 100000 } },
  mssql2005: { name: "MSSQL 2005", group: "Databases", safety: "broken", hashcat: 132 },
  mssql2012: { name: "MSSQL 2012", group: "Databases", safety: "weak", hashcat: 1731 },
  oracle11: { name: "Oracle 11g (S:)", group: "Databases", safety: "broken", hashcat: 112 },
  ldap_md5: { name: "LDAP {MD5}", group: "LDAP", safety: "broken" },
  ldap_smd5: { name: "LDAP {SMD5}", group: "LDAP", safety: "broken", uses: ["salt"] },
  ldap_sha: { name: "LDAP {SHA}", group: "LDAP", safety: "broken", hashcat: 101 },
  ldap_ssha: { name: "LDAP {SSHA}", group: "LDAP", safety: "broken", hashcat: 111, uses: ["salt"] },
  ldap_ssha256: { name: "LDAP {SSHA256}", group: "LDAP", safety: "weak", hashcat: 1411, uses: ["salt"] },
  ldap_ssha512: { name: "LDAP {SSHA512}", group: "LDAP", safety: "weak", hashcat: 1711, uses: ["salt"] },
  cisco4: { name: "Cisco type 4", group: "Cisco", safety: "broken", hashcat: 5700 },
  cisco7: { name: "Cisco type 7 (reversible)", group: "Cisco", safety: "broken" },
  cisco8: { name: "Cisco type 8", group: "Cisco", safety: "secure", hashcat: 40021, uses: ["salt"] },
  cisco9: { name: "Cisco type 9", group: "Cisco", safety: "secure", hashcat: 9300, uses: ["salt"] },
});
export type FormatId = keyof typeof FORMAT_INFO;
export const formatInfo = (id: string): FormatInfo => FORMAT_INFO[id as FormatId];
export const FORMAT_IDS = Object.keys(FORMAT_INFO) as FormatId[];
