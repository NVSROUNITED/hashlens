import { useMemo, useState } from "preact/hooks";
import { MODES } from "../core/catalog";
import { Badge, Field, Input, intro, Select } from "./parts";

const CATEGORIES = [...new Set(MODES.map((m) => m.category))].sort();

export const LibraryView = ({ open }: { open: (s: string) => void }) => {
  const [q, setQ] = useState(""), [cat, setCat] = useState(""), [n, setN] = useState(40);
  const found = useMemo(() => {
    const words = q.toLowerCase().split(/\s+/).filter(Boolean);
    return MODES.filter((m) => (!cat || m.category === cat) && words.every((w) => (/^\d+$/.test(w) ? String(m.mode).startsWith(w) || String(m.old ?? "").startsWith(w) || m.name.toLowerCase().includes(w) : `${m.name} ${m.category} ${m.john ?? ""}`.toLowerCase().includes(w))));
  }, [q, cat]);
  return (
    <main>
      {intro("Format library", `Every format hashcat 8.1 knows, with its mode number and a real example. hashcat 8 renumbered ${MODES.filter((m) => m.old && m.old !== m.mode).length} modes, so older numbers are listed too.`)}
      <section class="panel">
        <div class="grid two">
          <Field label="Search"><Input id="lib-find" value={q} set={(v) => { setQ(v); setN(40); }} placeholder="kerberos, office, 1000…" /></Field>
          <Field label="Category"><Select id="lib-category" value={cat} set={(v) => { setCat(v); setN(40); }} options={[["", "All categories"], ...CATEGORIES.map((c) => [c, c] as [string, string])]} /></Field>
        </div>
        <p class="muted" role="status">{found.length} {found.length === 1 ? "format" : "formats"}</p>
        <ul class="library">{found.slice(0, n).map((m) => {
          const usable = m.example && !/<[hbt]\d+>/.test(m.example);
          return (
            <li key={m.mode}>
              <div class="num mono">{m.mode}{m.old && m.old !== m.mode ? <small>was {m.old}</small> : m.old === null ? <small>new in 8</small> : null}</div>
              <div><strong>{m.name}</strong> <Badge safety={m.safety} /><small>{m.category}{m.john ? `, John: ${m.john}` : ""}</small>{m.example && <code>{m.example.slice(0, 220)}{m.example.length > 220 ? "…" : ""}</code>}</div>
              {usable && <button type="button" onClick={() => open(m.example)}>Identify</button>}
            </li>
          );
        })}</ul>
        {found.length > n && <button type="button" onClick={() => setN(n + 80)}>Show more</button>}
      </section>
    </main>
  );
};
