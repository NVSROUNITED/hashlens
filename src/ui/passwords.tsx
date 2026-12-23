import { useRef, useState } from "preact/hooks";
import { modeInfo } from "../core/catalog";
import { FORMAT_IDS, formatInfo, type FormatId } from "../core/formats";
import { call, cancelAll } from "./client";
import { Field, Input, intro, ModeNumber, Problem, Row, Select, Text } from "./parts";

const GROUPS = [...new Set(FORMAT_IDS.map((i) => formatInfo(i).group))];

const Check = () => {
  const [pw, setPw] = useState(""), [hash, setHash] = useState(""), [user, setUser] = useState(""), [r, setR] = useState<{ found?: string[]; error?: string; busy?: boolean }>();
  const go = async (e: Event) => {
    e.preventDefault();
    setR({ busy: true });
    try { setR({ found: await call("confirm", [pw, hash.trim(), { user }]) }); } catch (x) { setR({ error: (x as Error).message }); }
  };
  const edit = (f: (s: string) => void) => (s: string) => { setR(undefined); f(s); };
  return (
    <form class="panel" onSubmit={go}>
      <h2>Check a password against a hash</h2>
      <div class="grid">
        <Field label="Hash" wide><Text id="check-hash" value={hash} set={edit(setHash)} rows={2} placeholder="$2b$12$… or 8846F7EA…" /></Field>
        <Field label="Password"><Input id="check-password" value={pw} set={edit(setPw)} mono /></Field>
        <Field label="Username" hint="Only for PostgreSQL MD5."><Input id="check-user" value={user} set={edit(setUser)} mono /></Field>
      </div>
      <button class="primary" disabled={!hash.trim() || r?.busy}>{r?.busy ? "Checking…" : "Check password"}</button>
      {r?.found && (r.found.length ? <p class="good" role="status">Correct. Format: {r.found.map((x) => (x.startsWith("format:") ? formatInfo(x.slice(7)).name : x)).join(", ")}</p> : <p class="problem" role="status">This password does not make this hash.</p>)}
      {r?.error && <Problem>{r.error}</Problem>}
    </form>
  );
};

export const PasswordsView = () => {
  const [pw, setPw] = useState("Correct-Horse-42"), [which, setWhich] = useState("Windows"), [user, setUser] = useState("Administrator"), [salt, setSalt] = useState(""), [cost, setCost] = useState(""), [memory, setMemory] = useState("19456");
  const [rows, setRows] = useState<Partial<Record<FormatId, { value?: string; error?: string }>>>({}), [busy, setBusy] = useState(false), run = useRef(0);
  const single = which in Object.fromEntries(FORMAT_IDS.map((i) => [i, 1])) ? (which as FormatId) : null, info = single && formatInfo(single);
  const ids = single ? [single] : FORMAT_IDS.filter((i) => which === "all" || formatInfo(i).group === which), uses = new Set(ids.flatMap((i) => formatInfo(i).uses ?? []));
  const reset = <T,>(f: (v: T) => void) => (v: T) => { f(v); setRows({}); run.current++; if (busy) { cancelAll(); setBusy(false); } };
  const go = async (e: Event) => {
    e.preventDefault();
    if (busy) { run.current++; cancelAll(); return setBusy(false); }
    const n = ++run.current;
    setRows({});
    setBusy(true);
    for (const id of ids) {
      const c = formatInfo(id).cost, asked = single && cost ? Number(cost) : undefined;
      let row: { value?: string; error?: string };
      if (asked !== undefined && c && !(asked >= c.min && asked <= c.max)) row = { error: `${c.label} must be between ${c.min.toLocaleString()} and ${c.max.toLocaleString()}.` };
      else {
        try { row = { value: await call("password", [id, pw, { user, salt: salt || undefined, cost: asked, memory: Math.min(262144, Math.max(8, Number(memory) || 19456)) }]) }; } catch (x) { row = { error: (x as Error).message }; }
      }
      if (run.current !== n) return;
      setRows((r) => ({ ...r, [id]: row }));
    }
    setBusy(false);
  };
  return (
    <main>
      {intro("Password hashes", `${FORMAT_IDS.length} formats used by Windows, Linux, databases, web apps and network gear. Salts are random unless you set one.`)}
      <div class="split">
        <form class="panel controls" onSubmit={go}>
          <Field label="Password"><Input id="pw-text" value={pw} set={reset(setPw)} mono /></Field>
          <Field label="Format"><Select id="pw-format" value={which} set={(v) => { reset(setWhich)(v); setCost(""); }} options={[{ group: "Groups", items: [["all", `All ${FORMAT_IDS.length} formats`], ...GROUPS.map((g) => [g, g] as [string, string])] }, ...GROUPS.map((g) => ({ group: g, items: FORMAT_IDS.filter((i) => formatInfo(i).group === g).map((i) => [i, formatInfo(i).name] as [string, string]) }))]} /></Field>
          {uses.has("user") && <Field label="Username" hint="Part of the MS Cache, pwdump and PostgreSQL formats."><Input id="pw-user" value={user} set={reset(setUser)} mono /></Field>}
          {uses.has("salt") && <Field label="Salt (optional)" hint="Leave empty for a random salt."><Input id="pw-salt" value={salt} set={reset(setSalt)} mono /></Field>}
          {info?.cost && <Field label={info.cost.label} hint={`${info.cost.min.toLocaleString()} to ${info.cost.max.toLocaleString()}. Higher is slower to crack.`}><Input id="pw-cost" type="number" min={info.cost.min} max={info.cost.max} value={cost || String(info.cost.value)} set={reset(setCost)} /></Field>}
          {single && uses.has("memory") && <Field label="Memory (KiB)"><Input id="pw-memory" type="number" min={8} max={262144} value={memory} set={reset(setMemory)} /></Field>}
          <button class="primary">{busy ? "Stop" : ids.length > 1 ? `Create ${ids.length} hashes` : "Create hash"}</button>
        </form>
        <section class="panel results">
          {(single ? [info!.group] : GROUPS.filter((g) => ids.some((i) => formatInfo(i).group === g))).map((g) => (
            <div key={g}><h3>{g}</h3><ul class="rows">{ids.filter((i) => formatInfo(i).group === g).map((i) => {
              const f = formatInfo(i), m = f.hashcat ? modeInfo(f.hashcat) : undefined;
              return <Row key={i} name={<>{f.name}{m && <small class="mono"> <ModeNumber mode={m} /></small>}</>} safety={f.safety} value={rows[i]?.value} error={rows[i]?.error ?? (busy ? "Working…" : "Not created yet")} />;
            })}</ul></div>
          ))}
        </section>
      </div>
      <Check />
    </main>
  );
};
