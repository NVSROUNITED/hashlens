import type { ComponentChildren } from "preact";
import { useEffect, useRef, useState } from "preact/hooks";
import type { Safety } from "../core/algos";
import type { Mode } from "../core/catalog";

export const copyText = async (text: string) => {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const t = document.createElement("textarea");
    t.value = text;
    t.style.cssText = "position:fixed;opacity:0";
    document.body.append(t);
    t.select();
    const ok = document.execCommand("copy");
    t.remove();
    return ok;
  }
};

export const Copy = ({ text, label = "Copy" }: { text: string; label?: string }) => {
  const [state, set] = useState("");
  const timer = useRef<ReturnType<typeof setTimeout>>(undefined);
  useEffect(() => () => clearTimeout(timer.current), []);
  const go = async () => {
    set((await copyText(text)) ? "Copied" : "Select it");
    clearTimeout(timer.current);
    timer.current = setTimeout(() => set(""), 1400);
  };
  return <button type="button" class="copy" onClick={go} aria-label={`${label} to clipboard`} aria-live="polite">{state || label}</button>;
};

export const Field = ({ label, hint, children, wide }: { label: string; hint?: ComponentChildren; children: ComponentChildren; wide?: boolean }) => (
  <label class={wide ? "field wide" : "field"}><span>{label}</span>{children}{hint && <small>{hint}</small>}</label>
);

export const Text = ({ id, value, set, rows = 4, placeholder, mono = true }: { id: string; value: string; set: (s: string) => void; rows?: number; placeholder?: string; mono?: boolean }) => (
  <textarea id={id} class={mono ? "mono" : ""} rows={rows} value={value} placeholder={placeholder} spellcheck={false} autocapitalize="off" autocomplete="off" onInput={(e) => set(e.currentTarget.value)} />
);
export const Input = ({ id, value, set, placeholder, mono, type = "text", min, max }: { id: string; value: string; set: (s: string) => void; placeholder?: string; mono?: boolean; type?: "text" | "number"; min?: number; max?: number }) => (
  <input id={id} class={mono ? "mono" : ""} {...(type === "number" ? { type, inputMode: "numeric" as const, min, max } : { type: "text" as const, list: undefined })} value={value} placeholder={placeholder} spellcheck={false} autocapitalize="off" autocomplete="off" onInput={(e) => set(e.currentTarget.value)} />
);
export const Select = ({ id, value, set, options }: { id: string; value: string; set: (s: string) => void; options: ([string, string] | { group: string; items: [string, string][] })[] }) => (
  <select id={id} value={value} onChange={(e) => set(e.currentTarget.value)}>
    {options.map((o) => Array.isArray(o) ? <option key={o[0]} value={o[0]}>{o[1]}</option> : <optgroup key={o.group} label={o.group}>{o.items.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</optgroup>)}
  </select>
);
export const Segment = <T extends string>({ label, value, set, options }: { label: string; value: T; set: (v: T) => void; options: [T, string][] }) => (
  <div class="segment" role="group" aria-label={label}>
    {options.map(([v, l]) => <button type="button" key={v} aria-pressed={v === value} onClick={() => set(v)}>{l}</button>)}
  </div>
);

const SAFETY: Record<Safety, string> = { secure: "Secure", weak: "Weak", broken: "Broken", checksum: "Not for security" };
export const Badge = ({ safety }: { safety?: Safety }) => (safety ? <span class={`badge ${safety}`}>{SAFETY[safety]}</span> : null);
export const Problem = ({ children }: { children: ComponentChildren }) => <p class="problem" role="alert">{children}</p>;

export const Row = ({ name, value, error, safety, note, mark }: { name: ComponentChildren; value?: string; error?: string; safety?: Safety; note?: string; mark?: boolean }) => (
  <li class={mark ? "row mark" : "row"}>
    <div class="row-name"><strong>{name}</strong>{safety && safety !== "secure" && safety !== "checksum" && <Badge safety={safety} />}{note && <small>{note}</small>}</div>
    {value !== undefined ? <code>{value || <em>empty</em>}</code> : <span class="muted">{error ?? "…"}</span>}
    {value !== undefined && <Copy text={value} />}
  </li>
);

/** hashcat 8 renumbered some formats, so say so where it matters. */
export const ModeNumber = ({ mode }: { mode: Mode }) => (
  <>-m {mode.mode}{mode.old === null ? <small> new in hashcat 8</small> : mode.old !== mode.mode ? <small> or {mode.old} before hashcat 8</small> : null}</>
);
export const intro = (title: string, text: string) => <header class="intro"><h1>{title}</h1><p>{text}</p></header>;
