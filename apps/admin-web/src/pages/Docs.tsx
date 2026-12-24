import { Fragment, useEffect, useState, type ReactNode } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { toast } from "../ui";
import { SECTIONS, type Block, type L } from "./docsContent";

type Lang = "en" | "bn";
const UI = {
  title: { en: "Setup guide", bn: "সেটআপ গাইড" },
  intro: {
    en: "Everything you need to run the UESH harness: Docker or a Python venv, connecting your projects, keys and accounts, team hosting and fixes for common errors.",
    bn: "UESH হারনেস চালাতে যা যা লাগে: Docker বা Python venv, প্রজেক্ট কানেক্ট করা, কী ও অ্যাকাউন্ট, টিম হোস্টিং এবং সাধারণ সমস্যার সমাধান।",
  },
  contents: { en: "On this page", bn: "এই পাতায়" },
  signIn: { en: "Sign in", bn: "সাইন ইন" },
  panel: { en: "Back to the panel", bn: "প্যানেলে ফিরুন" },
  copy: { en: "Copy", bn: "কপি" },
  copied: { en: "Copied", bn: "কপি হয়েছে" },
  placeholders: {
    en: "Commands use placeholders such as you@example.com and PASTE_PUBLIC_KEY_HERE. Replace them with your own values; this page never shows real passwords or keys.",
    bn: "কমান্ডে you@example.com ও PASTE_PUBLIC_KEY_HERE-এর মতো placeholder আছে। এগুলো নিজের মান দিয়ে বদলান; এই পাতায় কখনো আসল পাসওয়ার্ড বা কী দেখানো হয় না।",
  },
} satisfies Record<string, L>;

/** Renders `code` spans inside plain text. */
function Inline({ text }: { text: string }) {
  return <>{text.split(/(`[^`]+`)/).map((part, i) =>
    part.startsWith("`") && part.endsWith("`") ? <code key={i}>{part.slice(1, -1)}</code> : <Fragment key={i}>{part}</Fragment>)}</>;
}

function CodeBlock({ block, lang }: { block: Extract<Block, { kind: "code" }>; lang: Lang }) {
  const [tab, setTab] = useState(0);
  const current = block.tabs[Math.min(tab, block.tabs.length - 1)];
  const copy = () => navigator.clipboard.writeText(current.code).then(
    () => toast(UI.copied[lang]), () => toast("Copy failed", "error"));
  return (
    <figure className="doc-code">
      {block.caption && <figcaption><Inline text={block.caption[lang]} /></figcaption>}
      <div className="doc-code-bar">
        {block.tabs.length > 1 ? (
          <div role="tablist" className="doc-tabs">
            {block.tabs.map((t, i) => (
              <button key={t.label} role="tab" aria-selected={i === tab} className={i === tab ? "on" : ""}
                onClick={() => setTab(i)}>{t.label}</button>
            ))}
          </div>
        ) : <span className="doc-shell">{current.label}</span>}
        <button className="btn small" onClick={copy}>{UI.copy[lang]}</button>
      </div>
      <pre><code>{current.code}</code></pre>
    </figure>
  );
}

function Cell({ value, lang }: { value: L | string; lang: Lang }) {
  return <Inline text={typeof value === "string" ? value : value[lang]} />;
}

function BlockView({ block, lang }: { block: Block; lang: Lang }): ReactNode {
  switch (block.kind) {
    case "p": return <p><Inline text={block.text[lang]} /></p>;
    case "steps": return <ol className="doc-steps">{block.items.map((s, i) => <li key={i}><Inline text={s[lang]} /></li>)}</ol>;
    case "list": return <ul>{block.items.map((s, i) => <li key={i}><Inline text={s[lang]} /></li>)}</ul>;
    case "code": return <CodeBlock block={block} lang={lang} />;
    case "note": return <div className={`notice ${block.tone === "warn" ? "warn" : ""}`}><Inline text={block.text[lang]} /></div>;
    case "table": return (
      <div className="doc-table">
        <table>
          <thead><tr>{block.head.map((h, i) => <th key={i}>{h[lang]}</th>)}</tr></thead>
          <tbody>{block.rows.map((r, i) => <tr key={i}>{r.map((c, j) => <td key={j}><Cell value={c} lang={lang} /></td>)}</tr>)}</tbody>
        </table>
      </div>
    );
  }
}

export function DocsPage({ signedIn }: { signedIn: boolean }) {
  const [params, setParams] = useSearchParams();
  const lang: Lang = (params.get("lang") ?? localStorage.getItem("uesh.lang")) === "bn" ? "bn" : "en";
  useEffect(() => {
    localStorage.setItem("uesh.lang", lang);
    document.title = `UESH ${UI.title[lang]}`;
    return () => { document.title = "UESH Policy Control"; };
  }, [lang]);
  useEffect(() => {  // the content renders after load, so jump to a #section link ourselves
    const id = decodeURIComponent(window.location.hash.slice(1));
    if (id) document.getElementById(id)?.scrollIntoView();
  }, []);
  const choose = (l: Lang) => setParams((p) => { p.set("lang", l); return p; }, { replace: true });
  const num = (n: number) => (lang === "bn" ? n.toLocaleString("bn-BD") : String(n));

  return (
    <div className="docs" lang={lang}>
      <header className="docs-top">
        <Link to="/" className="docs-brand">UESH<span>{UI.title[lang]}</span></Link>
        <div className="docs-lang" role="group" aria-label="Language">
          <button className={lang === "en" ? "on" : ""} aria-pressed={lang === "en"} onClick={() => choose("en")} lang="en">English</button>
          <button className={lang === "bn" ? "on" : ""} aria-pressed={lang === "bn"} onClick={() => choose("bn")} lang="bn">বাংলা</button>
        </div>
        <Link to="/" className="btn primary">{signedIn ? UI.panel[lang] : UI.signIn[lang]}</Link>
      </header>
      <div className="docs-body">
        <nav className="docs-toc" aria-label={UI.contents[lang]}>
          <span>{UI.contents[lang]}</span>
          <ol>{SECTIONS.map((s, i) => <li key={s.id}><a href={`#${s.id}`}><b>{num(i + 1)}</b>{s.title[lang]}</a></li>)}</ol>
        </nav>
        <main className="docs-main">
          <h1>{UI.title[lang]}</h1>
          <p className="docs-intro">{UI.intro[lang]}</p>
          <div className="notice">{UI.placeholders[lang]}</div>
          {SECTIONS.map((s, i) => (
            <section key={s.id} id={s.id} aria-labelledby={`${s.id}-h`}>
              <h2 id={`${s.id}-h`}><span className="docs-num">{num(i + 1)}</span>{s.title[lang]}</h2>
              {s.blocks.map((b, j) => <BlockView key={j} block={b} lang={lang} />)}
            </section>
          ))}
        </main>
      </div>
    </div>
  );
}
