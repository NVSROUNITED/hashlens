import { useMemo, useRef, useState } from "preact/hooks";
import { MODES } from "../core/catalog";
import { identify, type Finding, type Report } from "../core/identify";
import { describeFile } from "../core/magic";
import { formatInfo } from "../core/formats";
import { call } from "./client";
import { Badge, Copy, Input, ModeNumber, Problem, Row, Text } from "./parts";

const EXAMPLES: [string, string][] = [
  ["Linux password", "$6$72820166$U4DVzpcYxgw7MVVDGGvB2/H5lRistD5.Ah4upwENR5UtffLR4X4SxSzfREv8z6wVl0jRFX40/KnYVvK4829kD1"],
  ["NTLM", "8846F7EAEE8FB117AD06BDD830B7586C"],
  ["bcrypt", "$2b$12$EixZaYVK1fsbw1ZfbX3OXePaWxn96p36WQoeG6Lruj3vjPGga31lW"],
  ["JWT", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"],
  ["Nested Base64", "U0dWc2JHOGdkMjl5YkdRPQ=="],
  ["Vigenère", "Hyg sqefrtf kocjgz iw bzpl, ar avga uh pp vom rzu ohx ucfo hvg pikuo wvv nlbwsiu apdh ng mwxbu wulhf kjl nocft. Kw qck vlto oeavvh kygym bcl cym jczpn, iqr swyv wvzu uwws njlv bcl jhdh fvck qw."],
  ["Several hashes", "5f4dcc3b5aa765d61d8327deb882cf99\n5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8\n$1$38652870$DUjsu4TTlTsOe/xxZ05uf/\n{SSHA}FLzWcQqyle6Mo7NvrwXCMAmRzXQxNjYxMTYzNw==\ncbf43926"],
];
export const FIRST_EXAMPLE = EXAMPLES[0][1];

const LEVEL = { certain: "Certain", likely: "Likely", possible: "Possible" };

/** Several one-word lines are a list of hashes; anything with a header or spaces is one item. */
const asList = (s: string) => {
  const lines = s.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  return lines.length > 1 && !/^(-----|PuTTY|begin |\$ANSIBLE|\{\s*$)/.test(lines[0]) && lines.every((l) => !/\s/.test(l)) && !(lines.length > 1 && lines.every((l) => l.length === lines[0].length || l === lines.at(-1)) && /^[A-Za-z0-9+/]{60,76}$/.test(lines[0])) ? lines : null;
};

const Anatomy = ({ report }: { report: Report }) => {
  const labels = report.parts.filter((p) => p.label && p.text);
  return (
    <section class="anatomy" aria-label="Parts of the input">
      <p class="mono strip">{report.parts.map((p, i) => <span key={i} class={`p-${p.role}`} title={p.label}>{p.text.length > 700 ? `${p.text.slice(0, 700)}…` : p.text}</span>)}</p>
      <ul>{labels.map((p, i) => <li key={i} class={`p-${p.role}`}><b>{p.label}</b> {p.text.length <= 24 && p.role !== "digest" ? <code>{p.text}</code> : `${p.text.length} characters`}</li>)}</ul>
    </section>
  );
};

const Lead = ({ f, report }: { f: Finding; report: Report }) => (
  <section class="readout" aria-live="polite">
    <p class="kind">{f.kind}<span>{LEVEL[f.level]}</span></p>
    <h2>{f.name}</h2>
    <p>{f.why}</p>
    {f.output && <div class="output"><pre>{f.output}</pre><Copy text={f.output} /></div>}
    <dl>
      {f.safety && f.safety !== "checksum" && <div><dt>Strength</dt><dd><Badge safety={f.safety} /></dd></div>}
      {f.mode && <div><dt>hashcat</dt><dd><ModeNumber mode={f.mode} /></dd></div>}
      {f.mode?.john && <div><dt>John the Ripper</dt><dd>{f.mode.john}</dd></div>}
      <div><dt>Length</dt><dd>{report.facts.length.toLocaleString()}{report.facts.bytes ? ` (${report.facts.bytes} bytes)` : ""}</dd></div>
      <div><dt>Characters</dt><dd>{report.facts.charset}</dd></div>
      <div><dt>Entropy</dt><dd>{report.facts.entropy.toFixed(2)} bits each</dd></div>
    </dl>
  </section>
);

const Confirm = ({ hash }: { hash: string }) => {
  const [pw, setPw] = useState(""), [user, setUser] = useState("");
  const [r, setR] = useState<{ for: string; found?: string[]; error?: string; busy?: boolean }>();
  const key = `${hash}\n${pw}\n${user}`, shown = r?.for === key ? r : undefined;
  const go = async (e: Event) => {
    e.preventDefault();
    setR({ for: key, busy: true });
    try { setR({ for: key, found: await call("confirm", [pw, hash, { user }]) }); } catch (x) { setR({ for: key, error: (x as Error).message }); }
  };
  return (
    <form class="confirm" onSubmit={go}>
      <h3>Know the original text?</h3>
      <p>Enter it to prove which algorithm made this hash. Every supported algorithm, salt order and common nesting is tried.</p>
      <div class="inline">
        <Input id="confirm-text" value={pw} set={setPw} placeholder="Original text or password" mono />
        <Input id="confirm-user" value={user} set={setUser} placeholder="Username or salt (optional)" mono />
        <button class="primary" disabled={!!shown?.busy}>{shown?.busy ? "Checking…" : "Confirm"}</button>
      </div>
      {shown?.found && (shown.found.length
        ? <p class="good" role="status">Match: {shown.found.map((x) => (x.startsWith("format:") ? formatInfo(x.slice(7)).name : x)).join(", ")}</p>
        : <p class="problem" role="status">No match. The text is different, or the hash uses a salt or method that is not in the string.</p>)}
      {shown?.error && <Problem>{shown.error}</Problem>}
    </form>
  );
};

const One = ({ text }: { text: string }) => {
  const r = useMemo(() => identify(text), [text]);
  const [first, ...rest] = r.findings, hashy = first && r.findings.some((f) => f.mode || /hash/i.test(f.kind));
  if (!r.input) return <section class="readout empty"><h2>Paste something to begin</h2><p>A hash, a token, a key, an encoded string or a puzzle. You can also open a file.</p></section>;
  return (
    <>
      <div class="result">
        {first ? <Lead f={first} report={r} /> : (
          <section class="readout empty" aria-live="polite">
            <h2>No known format</h2>
            <p>{r.facts.length} characters, {r.facts.charset.toLowerCase()}, {r.facts.entropy.toFixed(2)} bits of entropy each. It may be plain text, a random password, or a hash with a part missing.</p>
          </section>
        )}
        <div class="strips">
          {r.layers.length > 1 && <section><h3>Layer by layer</h3><ol class="layers">{r.layers.map((l, i) => <li key={i}><strong>{l.name}</strong><code>{l.text.slice(0, 300)}</code></li>)}</ol></section>}
          {rest.length > 0 && <section><h3>Also fits</h3><ul class="also">{rest.map((f, i) => (
            <li key={i}>
              <div><strong>{f.name}</strong> <span class="muted">{LEVEL[f.level]}</span></div>
              <small>{f.why}</small>
              {f.output && <code>{f.output}</code>}
              <div class="tags">{f.mode && <span class="mono"><ModeNumber mode={f.mode} /></span>}{f.mode?.john && <span class="mono">{f.mode.john}</span>}<Badge safety={f.safety} /></div>
            </li>))}</ul></section>}
          {r.others.length > 0 && <details><summary>{r.others.length} more formats with the same shape</summary><ul class="others">{r.others.map((m) => <li key={m.mode}><span class="mono">{m.mode}</span> {m.name}</li>)}</ul></details>}
          {hashy && <Confirm hash={r.input} />}
        </div>
      </div>
    </>
  );
};

const Batch = ({ lines, open }: { lines: string[]; open: (s: string) => void }) => {
  const rows = useMemo(() => lines.slice(0, 500).map((l) => ({ l, r: identify(l) })), [lines.join("\n")]);
  const tally = new Map<string, number>();
  for (const { r } of rows) { const n = r.findings[0]?.name ?? "Unknown"; tally.set(n, (tally.get(n) ?? 0) + 1); }
  return (
    <section class="panel">
      <h2>{lines.length} lines, {tally.size} {tally.size === 1 ? "type" : "types"}</h2>
      <p class="muted">Each line is read on its own. Choose one to see its parts.</p>
      <ul class="batch">{rows.map(({ l, r }, i) => (
        <li key={i}><button type="button" onClick={() => open(l)}>
          <strong>{r.findings[0]?.name ?? "Unknown"}</strong>
          <span class="mono">{r.findings[0]?.mode ? `-m ${r.findings[0].mode.mode}` : r.findings[0]?.kind ?? ""}</span>
          <code>{l}</code>
        </button></li>))}</ul>
      {lines.length > 500 && <p class="muted">Showing the first 500 lines.</p>}
    </section>
  );
};

export const IdentifyView = ({ text, setText }: { text: string; setText: (s: string) => void }) => {
  const [file, setFile] = useState<{ name: string; size: number; what: ReturnType<typeof describeFile>; hashes?: { id: string; hex?: string }[]; error?: string }>();
  const [over, setOver] = useState(false), picker = useRef<HTMLInputElement>(null);
  const change = (s: string) => { setFile(undefined); setText(s); };
  const list = asList(text), report = useMemo(() => (text.trim() && !list ? identify(text) : null), [text]);
  const load = async (f?: File) => {
    if (!f) return;
    const head = new Uint8Array(await f.slice(0, 1 << 20).arrayBuffer());
    if (f.size < 100_000 && !head.includes(0)) {
      try { return change(new TextDecoder("utf-8", { fatal: true }).decode(head)); } catch { /* not text */ }
    }
    const info = { name: f.name, size: f.size, what: describeFile(head) };
    setFile(info);
    call("hashFile", [["md5", "sha1", "sha256"], f]).then((hashes) => setFile((x) => (x?.name === f.name ? { ...x, hashes } : x)), (e: Error) => setFile((x) => x && { ...x, error: e.message }));
  };
  return (
    <main>
      <section class={over ? "paste over" : "paste"} onDragOver={(e) => { e.preventDefault(); setOver(true); }} onDragLeave={() => setOver(false)}
        onDrop={(e) => { e.preventDefault(); setOver(false); const f = e.dataTransfer?.files[0]; if (f) void load(f); else { const t = e.dataTransfer?.getData("text"); if (t) change(t); } }}>
        <header class="paste-head">
          <h1>What is this?</h1>
          <p>Paste a hash, cipher, token or key. {MODES.length} hash formats, plus encodings, keys, addresses and classical ciphers.</p>
        </header>
        <div class="paste-box">
          <label class="sr" for="identify-text">Text to identify</label>
          <Text id="identify-text" value={text} set={change} rows={4} placeholder="Paste here, one item or one per line" />
          <div class="tools">
            <button type="button" onClick={() => picker.current?.click()}>Open file</button>
            <button type="button" onClick={() => { change(""); document.getElementById("identify-text")?.focus(); }} disabled={!text && !file}>Clear</button>
            <input ref={picker} type="file" hidden onChange={(e) => { void load(e.currentTarget.files?.[0]); e.currentTarget.value = ""; }} />
          </div>
        </div>
        <div class="examples"><span>Try</span>{EXAMPLES.map(([n, v]) => <button type="button" key={n} aria-pressed={text === v} onClick={() => change(v)}>{n}</button>)}</div>
        {!file && report && report.findings.length > 0 && <Anatomy report={report} />}
      </section>
      {file ? (
        <div class="result">
          <section class="readout"><p class="kind">{file.what.kind}</p><h2>{file.what.name}</h2><p>{file.what.note}</p><dl><div><dt>File</dt><dd>{file.name}</dd></div><div><dt>Size</dt><dd>{file.size.toLocaleString()} bytes</dd></div></dl></section>
          <div class="strips"><section><h3>Fingerprints</h3>{file.error && <Problem>{file.error}</Problem>}<ul class="rows">{["MD5", "SHA-1", "SHA-256"].map((n, i) => <Row key={n} name={n} value={file.hashes?.[i].hex} />)}</ul></section></div>
        </div>
      ) : list ? <Batch lines={list} open={change} /> : <One text={text} />}
    </main>
  );
};
