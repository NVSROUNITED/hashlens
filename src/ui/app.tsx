import { useEffect, useState } from "preact/hooks";
import { EncodeView } from "./encode";
import { EncryptView } from "./encrypt";
import { HashView } from "./hash";
import { FIRST_EXAMPLE, IdentifyView } from "./identify";
import { KeysView } from "./keys";
import { LibraryView } from "./library";
import { PasswordsView } from "./passwords";

const TABS = [["identify", "Identify"], ["hash", "Hash"], ["passwords", "Passwords"], ["encrypt", "Encrypt"], ["keys", "Keys"], ["encode", "Encode"], ["library", "Library"]] as const;
type Tab = (typeof TABS)[number][0];
const current = (): Tab => TABS.find(([t]) => `#${t}` === location.hash)?.[0] ?? "identify";

export const App = () => {
  const [tab, setTab] = useState<Tab>(current), [text, setText] = useState(FIRST_EXAMPLE), [seen, setSeen] = useState(() => new Set<Tab>([current()]));
  useEffect(() => {
    const f = () => { setTab(current()); setSeen((s) => new Set(s).add(current())); scrollTo(0, 0); };
    addEventListener("hashchange", f);
    return () => removeEventListener("hashchange", f);
  }, []);
  useEffect(() => document.querySelector(".bar [aria-current]")?.scrollIntoView({ block: "nearest", inline: "center" }), [tab]);
  const open = (s: string) => { setText(s); location.hash = "identify"; };
  const views: Record<Tab, () => preact.JSX.Element> = {
    identify: () => <IdentifyView text={text} setText={setText} />, hash: () => <HashView />, passwords: () => <PasswordsView />, encrypt: () => <EncryptView />,
    keys: () => <KeysView />, encode: () => <EncodeView />, library: () => <LibraryView open={open} />,
  };
  return (
    <>
      <header class="bar">
        <a class="logo" href="#identify" aria-label="Hashlens home"><svg viewBox="0 0 32 32" aria-hidden="true"><path d="M12 5 9 27M22 5l-3 22M5 12h22M4 20h22" /><path class="dot" d="M20.5 16h5" /></svg>Hashlens</a>
        <nav aria-label="Tools">{TABS.map(([t, l]) => <a key={t} href={`#${t}`} aria-current={t === tab ? "page" : undefined}>{l}</a>)}</nav>
      </header>
      {/* Visited tools stay mounted, so switching never loses what was typed. */}
      {TABS.filter(([t]) => seen.has(t)).map(([t]) => <div key={t} hidden={t !== tab}>{views[t]()}</div>)}
      <footer><p>Everything runs in this page. Nothing you enter is sent or saved.</p><p>Use it on data you own or have permission to test.</p></footer>
    </>
  );
};
