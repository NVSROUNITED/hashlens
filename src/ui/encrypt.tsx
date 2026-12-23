import { useState } from "preact/hooks";
import { b64, hex, random, readable, unb64, unhex } from "../core/bytes";
import { CIPHERS } from "../core/cipherinfo";
import { call, useAsync } from "./client";
import { toBytes, type InputKind } from "./hash";
import { Badge, Copy, Field, Input, intro, Problem, Segment, Select, Text } from "./parts";

const OPENSSL: Record<string, string> = { aes: "aes-{bits}-{mode}", des3: "des-ede3-{mode}", sm4: "sm4-{mode}", blowfish: "bf-{mode}", des: "des-{mode}" };
const auto = (s: string): InputKind => (/^(0x)?([0-9a-f]{2}\s*)+$/i.test(s.trim()) ? "hex" : "base64");

export const EncryptView = () => {
  const [enc, setEnc] = useState<"encrypt" | "decrypt">("encrypt"), [id, setId] = useState("aes"), [mode, setMode] = useState("GCM"), [size, setSize] = useState("32");
  const [text, setText] = useState("Meet me at the old library at nine."), [ct, setCt] = useState(""), [inKind, setInKind] = useState<InputKind>("text"), [out, setOut] = useState<"base64" | "hex">("base64");
  const [keyMode, setKeyMode] = useState<"passphrase" | "raw">("passphrase"), [pass, setPass] = useState("correct horse battery staple"), [kdf, setKdf] = useState<"pbkdf2" | "sha256" | "md5">("pbkdf2"), [iter, setIter] = useState("100000");
  const [key, setKey] = useState(() => hex(random(32))), [iv, setIv] = useState(() => hex(random(12)));
  const info = CIPHERS.find((c) => c.id === id)!, m = info.modes.find((x) => x.name === mode) ?? info.modes[0], n = info.keys.includes(+size) ? +size : info.keys[0], on = enc === "encrypt";
  const fresh = (k: number, v: number) => { setKey(hex(random(k))); setIv(hex(random(v))); };
  const pick = (c: string) => { const i = CIPHERS.find((x) => x.id === c)!; setId(c); setMode(i.modes[0].name); setSize(String(i.keys[0])); fresh(i.keys[0], i.modes[0].iv); };
  const input = on ? text : ct;
  const r = useAsync(async () => {
    const data = on ? toBytes(text, inKind) : auto(ct) === "hex" ? unhex(ct) : unb64(ct);
    if (!on && !ct.trim()) return null;
    if (keyMode === "raw") return { out: await call("cipher", [id, m.name, unhex(key), unhex(iv), data, on]), key: "", iv: "", salt: "" };
    return call("passphrase", [id, m.name, n, { text: pass, kdf, iterations: Math.min(5_000_000, Math.max(1, Number(iter) || 1)) }, data, on]);
  }, [on, id, m.name, n, input, inKind, keyMode, pass, kdf, iter, key, iv], 250);
  const plain = r.value && !on ? readable(r.value.out) : null;
  const shown = r.value ? (on ? (out === "hex" ? hex(r.value.out) : b64(r.value.out)) : plain ?? hex(r.value.out)) : "";
  const cmd = keyMode === "passphrase" && OPENSSL[id] && !m.auth && out === "base64"
    ? `openssl enc -d -${OPENSSL[id].replace("{bits}", String(n * 8)).replace("{mode}", m.name.toLowerCase())} -a -A ${kdf === "pbkdf2" ? `-pbkdf2 -iter ${iter}` : `-md ${kdf}`} -in message.txt` : "";
  return (
    <main>
      {intro("Encrypt and decrypt", `${CIPHERS.length} ciphers, from AES and ChaCha20 to the old ones you may still have to read.`)}
      <div class="split">
        <section class="panel controls">
          <Segment label="Direction" value={enc} set={(v) => { if (v === "decrypt" && r.value && on) setCt(shown); setEnc(v); }} options={[["encrypt", "Encrypt"], ["decrypt", "Decrypt"]]} />
          <Field label="Cipher" hint={<><Badge safety={info.safety} /> {info.note}</>}><Select id="enc-cipher" value={id} set={pick} options={CIPHERS.map((c) => [c.id, c.name])} /></Field>
          <div class="pair">
            <Field label="Mode"><Select id="enc-mode" value={m.name} set={(v) => { setMode(v); setIv(hex(random(info.modes.find((x) => x.name === v)!.iv))); }} options={info.modes.map((x) => [x.name, x.name])} /></Field>
            <Field label="Key size"><Select id="enc-size" value={String(n)} set={(v) => { setSize(v); setKey(hex(random(+v))); }} options={info.keys.map((k) => [String(k), `${k * 8} bits`])} /></Field>
          </div>
          {m.name === "ECB" && <p class="problem">ECB shows which blocks are equal. Use it only to read old data.</p>}
          <Segment label="Key type" value={keyMode} set={setKeyMode} options={[["passphrase", "Passphrase"], ["raw", "Raw key"]]} />
          {keyMode === "passphrase" ? <>
            <Field label="Passphrase"><Input id="enc-passphrase" value={pass} set={setPass} mono /></Field>
            <div class="stack">
              <Field label="Key derivation"><Select id="enc-kdf" value={kdf} set={(v) => setKdf(v as "md5")} options={[["pbkdf2", "PBKDF2-SHA256"], ["sha256", "OpenSSL 1.1 default"], ["md5", "OpenSSL 1.0, CryptoJS"]]} /></Field>
              {kdf === "pbkdf2" && <Field label="Iterations"><Input id="enc-iterations" type="number" min={1} max={5000000} value={iter} set={setIter} /></Field>}
            </div>
          </> : <>
            <Field label="Key (hex)" hint={`${n} bytes${info.anyKey ? ", or any length" : ""}`}><Input id="enc-key" value={key} set={setKey} mono /></Field>
            {m.iv > 0 && <Field label="IV or nonce (hex)" hint={`${m.iv} bytes. Never use the same one twice with a key.`}><Input id="enc-iv" value={iv} set={setIv} mono /></Field>}
            <button type="button" onClick={() => fresh(n, m.iv)}>New random key{m.iv ? " and IV" : ""}</button>
          </>}
        </section>
        <section class="panel results">
          {on ? <>
            <Field label="Message" wide><Text id="enc-text" value={text} set={setText} rows={6} mono={inKind !== "text"} /></Field>
            <Segment label="Message type" value={inKind} set={setInKind} options={[["text", "Text"], ["hex", "Hex"], ["base64", "Base64"]]} />
          </> : <Field label="Ciphertext (Base64 or hex)" wide><Text id="enc-ciphertext" value={ct} set={setCt} rows={6} placeholder="U2FsdGVkX1…" /></Field>}
          <div class="big-out">
            <header><h3>{on ? "Ciphertext" : plain === null && r.value ? "Decrypted bytes (hex)" : "Decrypted message"}</h3>{shown && <Copy text={shown} />}</header>
            {r.error ? <Problem>{r.error}</Problem> : <pre class={r.busy ? "mono dim" : "mono"}>{shown || (r.busy ? "Working…" : "Nothing to show yet")}</pre>}
          </div>
          {on && <Segment label="Output" value={out} set={setOut} options={[["base64", "Base64"], ["hex", "Hex"]]} />}
          {r.value?.salt && !r.error && <details><summary>Derived key, IV and salt</summary><ul class="rows"><Row1 n="Key" v={r.value.key} />{r.value.iv && <Row1 n="IV" v={r.value.iv} />}<Row1 n="Salt" v={r.value.salt} /></ul></details>}
          {on && cmd && <div class="command"><p>The same message opens with OpenSSL:</p><pre class="mono">{cmd}</pre><Copy text={cmd} /></div>}
        </section>
      </div>
    </main>
  );
};
const Row1 = ({ n, v }: { n: string; v: string }) => <li class="row"><div class="row-name"><strong>{n}</strong></div><code>{v}</code><Copy text={v} /></li>;
