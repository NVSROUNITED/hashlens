import { useMemo, useState } from "preact/hooks";
import { hex, readable, utf8 } from "../core/bytes";
import { CLASSICS, coincidence, crackCaesar, crackVigenere } from "../core/classical";
import { CODECS } from "../core/codecs";
import { Copy, Field, Input, intro, Problem, Row, Segment, Select, Text } from "./parts";

const attempt = <T,>(f: () => T): { value?: T; error?: string } => { try { return { value: f() }; } catch (e) { return { error: (e as Error).message }; } };

export const EncodeView = () => {
  const [tab, setTab] = useState<"codec" | "classic">("codec"), [dir, setDir] = useState<"encode" | "decode">("encode");
  const [text, setText] = useState("Hello, world! ✓"), [code, setCode] = useState("SGVsbG8sIHdvcmxkIQ=="), [id, setId] = useState("vigenere"), [msg, setMsg] = useState("Attack the east wall of the castle at dawn"), [key, setKey] = useState("LEMON"), [undo, setUndo] = useState<"encrypt" | "decrypt">("encrypt");
  const c = CLASSICS.find((x) => x.id === id)!;
  const encoded = useMemo(() => CODECS.map((x) => ({ x, ...attempt(() => x.encode(utf8(text))) })), [text]);
  const decoded = useMemo(() => CODECS.map((x) => { const r = attempt(() => x.decode(code)); const t = r.value && readable(r.value); return { x, text: t, hex: r.value && !t ? hex(r.value) : undefined, error: r.error }; })
    .filter((r) => code.trim() && !r.error && r.text !== code.trim() && (r.text || r.hex)).sort((a, b) => +!!b.text - +!!a.text), [code]);
  const out = attempt(() => c.run(msg, key, undo === "decrypt"));
  const shifts = useMemo(() => crackCaesar(msg), [msg]), vig = useMemo(() => crackVigenere(msg), [msg]);
  const letters = msg.replace(/[^a-z]/gi, "").length;
  return (
    <main>
      {intro("Encodings and classical ciphers", `${CODECS.length} encodings side by side, and ${CLASSICS.length} pen-and-paper ciphers with a code breaker.`)}
      <Segment label="Section" value={tab} set={setTab} options={[["codec", "Encodings"], ["classic", "Classical ciphers"]]} />
      {tab === "codec" ? (
        <div class="split">
          <section class="panel controls">
            <Segment label="Direction" value={dir} set={setDir} options={[["encode", "Encode"], ["decode", "Decode"]]} />
            <Field label={dir === "encode" ? "Text" : "Encoded text"} wide><Text id={`codec-${dir}`} value={dir === "encode" ? text : code} set={dir === "encode" ? setText : setCode} rows={7} mono={dir === "decode"} /></Field>
            {dir === "decode" && <p class="muted">Every encoding that accepts this text is listed. Readable results come first.</p>}
          </section>
          <section class="panel results"><ul class="rows">
            {dir === "encode" ? encoded.map((r) => <Row key={r.x.id} name={r.x.name} value={r.value} error={r.error} />)
              : decoded.length ? decoded.map((r) => <Row key={r.x.id} name={r.x.name} note={r.text ? undefined : "bytes in hex"} value={r.text ?? r.hex} />) : <li class="muted">No encoding fits this text.</li>}
          </ul></section>
        </div>
      ) : (
        <div class="split">
          <section class="panel controls">
            <Segment label="Direction" value={undo} set={setUndo} options={[["encrypt", "Encrypt"], ["decrypt", "Decrypt"]]} />
            <Field label="Cipher"><Select id="classic-cipher" value={id} set={(v) => { setId(v); setKey(CLASSICS.find((x) => x.id === v)!.key?.value ?? ""); }} options={CLASSICS.map((x) => [x.id, x.name])} /></Field>
            {c.key && <Field label={c.key.label}><Input id="classic-key" value={key} set={setKey} mono /></Field>}
            <Field label="Text" wide><Text id="classic-text" value={msg} set={setMsg} rows={5} mono={false} /></Field>
          </section>
          <section class="panel results">
            <div class="big-out"><header><h3>{undo === "encrypt" ? "Encrypted" : "Decrypted"}</h3>{out.value && <Copy text={out.value} />}</header>
              {out.error ? <Problem>{out.error}</Problem> : <pre class="mono">{out.value}</pre>}</div>
            {out.value && <button type="button" onClick={() => { setMsg(out.value!); setUndo(undo === "encrypt" ? "decrypt" : "encrypt"); }}>Use result as input</button>}
            <h3>Break it without the key</h3>
            <p class="muted">Index of coincidence {coincidence(msg).toFixed(3)}. English is about 0.067, a Vigenère text falls towards 0.038.{letters < 60 ? " Statistics need about 60 letters or more to be reliable." : ""}</p>
            {vig && <ul class="rows"><Row name={`Vigenère, key ${vig.key}`} value={vig.text} /></ul>}
            <details open={!vig}><summary>All 26 Caesar shifts, most English-like first</summary><ul class="rows tight">{shifts.map((s) => <Row key={s.shift} name={s.shift === 13 ? "Shift 13 (ROT13)" : `Shift ${s.shift}`} value={s.text} />)}</ul></details>
          </section>
        </div>
      )}
    </main>
  );
};
