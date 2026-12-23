import { useState } from "preact/hooks";
import { generate, KEY_TYPES, rsaDecrypt, rsaEncrypt, sign, verify, type KeyPairText, type KeyType } from "../core/keys";
import { Copy, Field, intro, Problem, Segment, Text } from "./parts";

type Job = "sign" | "verify" | "encrypt" | "decrypt";
const JOBS: Record<Job, { label: string; key: "private" | "public"; second?: string; message: string; button: string }> = {
  sign: { label: "Sign", key: "private", message: "Message", button: "Sign message" },
  verify: { label: "Verify", key: "public", message: "Message", second: "Signature (Base64)", button: "Verify signature" },
  encrypt: { label: "RSA encrypt", key: "public", message: "Message", button: "Encrypt with public key" },
  decrypt: { label: "RSA decrypt", key: "private", message: "Ciphertext (Base64)", button: "Decrypt with private key" },
};
const Block = ({ name, text, note }: { name: string; text: string; note?: string }) => (
  <div class="big-out"><header><h3>{name}</h3><Copy text={text} /></header>{note && <p class="muted">{note}</p>}<pre class="mono">{text}</pre></div>
);

export const KeysView = () => {
  const [type, setType] = useState<KeyType>("ed25519"), [pair, setPair] = useState<KeyPairText>(), [busy, setBusy] = useState(false), [error, setError] = useState("");
  const [job, setJob] = useState<Job>("sign"), [pem, setPem] = useState({ private: "", public: "" }), [msg, setMsg] = useState("I agree to the terms."), [ct, setCt] = useState(""), [sig, setSig] = useState("");
  const [res, setRes] = useState<{ text?: string; good?: string; bad?: string }>();
  const make = async () => {
    setBusy(true); setError("");
    try { const p = await generate(type); setPair(p); setPem({ private: p.privatePem, public: p.publicPem }); setRes(undefined); } catch (e) { setError((e as Error).message); }
    setBusy(false);
  };
  const j = JOBS[job], body = job === "decrypt" ? ct : msg;
  const go = async (e: Event) => {
    e.preventDefault(); setRes(undefined);
    try {
      if (job === "sign") { const r = await sign(pem.private, msg); setSig(r.signature); setRes({ text: r.signature, good: `Signed: ${r.with}.` }); }
      else if (job === "verify") { const r = await verify(pem.public, msg, sig); setRes(r.ok ? { good: `Valid signature: ${r.with}.` } : { bad: "Not valid. The message, signature or key does not match." }); }
      else if (job === "encrypt") { const r = await rsaEncrypt(pem.public, msg); setCt(r); setRes({ text: r, good: "Encrypted with RSA-OAEP and SHA-256." }); }
      else setRes({ text: await rsaDecrypt(pem.private, ct), good: "Decrypted." });
    } catch (x) { setRes({ bad: (x as Error).message }); }
  };
  return (
    <main>
      {intro("Key pairs and signatures", "Made by your browser's own cryptography. Keys exist only on this page until you copy them.")}
      <div class="split">
        <section class="panel controls">
          <div class="choices" role="radiogroup" aria-label="Key type">{KEY_TYPES.map((k) => (
            <button type="button" role="radio" aria-checked={type === k.id} key={k.id} onClick={() => setType(k.id)}><strong>{k.name}</strong><small>{k.note}</small></button>))}</div>
          <button type="button" class="primary" onClick={make} disabled={busy}>{busy ? "Creating…" : "Create key pair"}</button>
          {error && <Problem>{error}</Problem>}
        </section>
        <section class="panel results">
          {pair ? <>
            {pair.ssh && <Block name="SSH public key" text={pair.ssh} note={`Fingerprint ${pair.fingerprint}`} />}
            <Block name="Public key" text={pair.publicPem} />
            <Block name="Private key" text={pair.privatePem} note="Not encrypted. Anyone who has it can act as you." />
            <details><summary>Private key as JWK</summary><Block name="JSON Web Key" text={pair.jwk} /></details>
          </> : <div class="blank"><h2>No key yet</h2><p>Pick a type and create a pair. You get PEM, JWK and, where it applies, the SSH line and its fingerprint.</p></div>}
        </section>
      </div>
      <form class="panel" onSubmit={go}>
        <h2>Use a key</h2>
        <Segment label="Action" value={job} set={(v) => { setJob(v); setRes(undefined); }} options={(Object.keys(JOBS) as Job[]).map((k) => [k, JOBS[k].label])} />
        <div class="grid two">
          <Field label={j.key === "private" ? "Private key (PEM)" : "Public key (PEM)"}><Text id={`key-${j.key}`} value={pem[j.key]} set={(s) => setPem({ ...pem, [j.key]: s })} rows={6} placeholder={`-----BEGIN ${j.key.toUpperCase()} KEY-----`} /></Field>
          <div class="stack">
            <Field label={j.message}><Text id="key-message" value={body} set={job === "decrypt" ? setCt : setMsg} rows={3} mono={job === "decrypt"} /></Field>
            {j.second && <Field label={j.second}><Text id="key-signature" value={sig} set={setSig} rows={2} /></Field>}
          </div>
        </div>
        <button class="primary" disabled={!pem[j.key].trim() || !body}>{j.button}</button>
        {res?.good && <p class="good" role="status">{res.good}</p>}{res?.bad && <Problem>{res.bad}</Problem>}
        {res?.text !== undefined && <Block name="Result" text={res.text} />}
      </form>
    </main>
  );
};
