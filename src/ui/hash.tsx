import { useMemo, useRef, useState } from "preact/hooks";
import { ALGOS, algo, GROUPS } from "../core/algos";
import { b64, unb64, unhex, utf8 } from "../core/bytes";
import type { HashRow } from "../worker";
import { call, useAsync } from "./client";
import { Field, Input, intro, Problem, Row, Segment, Select, Text } from "./parts";

const COMMON = ["md5", "sha1", "sha256", "sha512", "sha3_256", "ntlm", "md4", "blake2b512", "blake3", "ripemd160", "crc32"];
export type InputKind = "text" | "hex" | "base64";
export const toBytes = (s: string, k: InputKind) => (k === "text" ? utf8(s) : k === "hex" ? unhex(s) : unb64(s));

export const HashView = () => {
  const [text, setText] = useState("The quick brown fox jumps over the lazy dog"), [kind, setKind] = useState<InputKind | "file">("text");
  const [group, setGroup] = useState("common"), [find, setFind] = useState(""), [key, setKey] = useState(""), [out, setOut] = useState<"hex" | "HEX" | "b64">("hex"), [want, setWant] = useState("");
  const [file, setFile] = useState<File>(), [progress, setProgress] = useState(0), picker = useRef<HTMLInputElement>(null);
  const ids = useMemo(() => {
    const q = find.toLowerCase().replace(/[\s-]/g, "");
    return ALGOS.filter((a) => (q ? (a.name + a.id).toLowerCase().replace(/[\s-]/g, "").includes(q) : group === "common" ? COMMON.includes(a.id) : group === "all" || a.group === group) && (!key || kind === "file" || a.block)).map((a) => a.id);
  }, [find, group, key, kind]);
  const r = useAsync<HashRow[]>(() => {
    if (kind === "file") { setProgress(0); return file ? call("hashFile", [ids, file], setProgress) : null; }
    return call("hash", [ids, toBytes(text, kind), key ? utf8(key) : undefined]);
  }, [ids.join(), text, kind, file, key]);
  const show = (h: string) => (out === "HEX" ? h.toUpperCase() : out === "b64" ? b64(unhex(h)) : h);
  const w = want.trim().toLowerCase(), hit = w && r.value?.find((x) => x.hex && (x.hex === w || b64(unhex(x.hex)) === want.trim()));
  const groups = GROUPS.filter((g) => ids.some((i) => algo(i).group === g));
  return (
    <main>
      {intro("Create hashes", `${ALGOS.length} algorithms, computed as you type. Files are read on your device and never uploaded.`)}
      <div class="split">
        <section class="panel controls">
          <Segment label="Input type" value={kind} set={setKind} options={[["text", "Text"], ["hex", "Hex"], ["base64", "Base64"], ["file", "File"]]} />
          {kind === "file" ? (
            <div class="drop" onDragOver={(e) => e.preventDefault()} onDrop={(e) => { e.preventDefault(); setFile(e.dataTransfer?.files[0]); }}>
              <p>{file ? <><strong>{file.name}</strong><br />{file.size.toLocaleString()} bytes</> : "Choose a file of any size, or drop one here."}</p>
              <button type="button" onClick={() => picker.current?.click()}>{file ? "Change file" : "Choose file"}</button>
              <input ref={picker} type="file" hidden onChange={(e) => setFile(e.currentTarget.files?.[0])} />
              {r.busy && file && <progress value={progress} max={1} aria-label="Reading file" />}
            </div>
          ) : <Field label="Input" wide><Text id="hash-text" value={text} set={setText} rows={5} /></Field>}
          <Field label="Algorithms"><Select id="hash-group" value={group} set={(g) => { setGroup(g); setFind(""); }} options={[["common", "Most used"], ["all", `All ${ALGOS.length}`], ...GROUPS.map((g) => [g, g] as [string, string])]} /></Field>
          <Field label="Search all algorithms"><Input id="hash-find" value={find} set={setFind} placeholder="sha3, whirlpool, crc…" /></Field>
          <details open={innerWidth > 900}><summary>HMAC, compare and output</summary><div class="stack">
          {kind !== "file" && <Field label="HMAC key (optional)" hint="With a key, every result becomes an HMAC."><Input id="hash-key" value={key} set={setKey} mono /></Field>}
          <Field label="Compare with" hint={want ? (hit ? `Matches ${algo(hit.id).name}.` : r.busy ? "Checking…" : "No match in the list shown.") : "Paste a published checksum to check a download."}><Input id="hash-want" value={want} set={setWant} mono /></Field>
          <Segment label="Output" value={out} set={setOut} options={[["hex", "hex"], ["HEX", "HEX"], ["b64", "Base64"]]} />
          </div></details>
        </section>
        <section class="panel results">
          {r.error && <Problem>{r.error}</Problem>}
          {!ids.length && <p class="muted">No algorithm matches{find ? ` "${find}"` : ""}.{key ? " Checksums and extendable-output functions have no HMAC." : ""}</p>}
          {!r.error && groups.map((g) => (
            <div key={g}>{groups.length > 1 && <h3>{g}</h3>}
              <ul class="rows">{ids.filter((i) => algo(i).group === g).map((i) => {
                const a = algo(i), x = r.value?.find((y) => y.id === i);
                return <Row key={i} name={key && kind !== "file" ? `HMAC-${a.name}` : a.name} note={`${a.bits} bits`} safety={a.safety} value={x?.hex === undefined ? undefined : show(x.hex)} error={x?.error ?? (kind === "file" && !file ? "Choose a file" : undefined)} mark={!!hit && hit.id === i} />;
              })}</ul></div>
          ))}
        </section>
      </div>
    </main>
  );
};
