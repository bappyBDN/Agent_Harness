import { StrictMode, useState } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Link, Navigate, NavLink, Route, Routes, useLocation } from "react-router-dom";
import { QueryClient, QueryClientProvider, useQuery } from "@tanstack/react-query";
import "@fontsource/ibm-plex-sans/400.css";
import "@fontsource/ibm-plex-sans/500.css";
import "@fontsource/ibm-plex-sans/600.css";
import "@fontsource/ibm-plex-mono/400.css";
import "./styles.css";
import { ApiError, errorText, get } from "./api";
import { AuthProvider, useAuth } from "./auth";
import { Loading, PageErrorBoundary, Toaster } from "./ui";
import { DocDetail, DocNew, Imports, KnowledgeList } from "./pages/Knowledge";
import { AgentDetail, AgentNew, AgentsList, PackDetail, PacksList, ValidatorsPage } from "./pages/Policy";
import { RuleDetail, RuleNew, RulesList } from "./pages/Rules";
import { DocsPage } from "./pages/Docs";
import { AuditPage, ExceptionsPage, Overview, ReleaseDetail, ReleasesList, UsersPage } from "./pages/Governance";

const qc = new QueryClient({
  defaultOptions: {
    queries: {
      retry: (n, e) => !(e instanceof ApiError && e.status < 500) && n < 2,
      refetchOnWindowFocus: false,
    },
  },
});

function Login() {
  const { signIn } = useAuth();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [show, setShow] = useState(false);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  return (
    <div className="login">
      <aside className="login-story">
        <div className="login-brand">UESH<span>Universal Engineering and Security Harness</span></div>
        <div>
          <h1>Rules your coding agents follow, approved by people and signed before use.</h1>
          <ol className="chain" aria-label="How a rule reaches your code">
            <li><b>Write</b>Rules, guides, packs and agents are authored here.</li>
            <li><b>Review</b>A second person approves every change. Nobody approves their own.</li>
            <li><b>Sign</b>The worker signs the release and stores it in a git registry.</li>
            <li className="sealed"><b>Verify</b>Each project checks the signature before its agents and scanners use it.</li>
          </ol>
        </div>
        <p className="login-foot">Open source under the Apache-2.0 licence.</p>
      </aside>
      <main className="login-main">
        <form className="login-card" onSubmit={async (e) => {
          e.preventDefault(); setBusy(true); setErr("");
          try { await signIn(email, password); } catch (x) { setErr(errorText(x)); } finally { setBusy(false); }
        }}>
          <h2>Sign in to the policy panel</h2>
          <p className="muted small">Accounts are created by the owner. There is no public sign-up.</p>
          <label className="field"><span>Email</span><input type="email" autoComplete="username" value={email} onChange={(e) => setEmail(e.target.value)} required autoFocus /></label>
          <label className="field"><span>Password</span>
            <span className="pw">
              <input type={show ? "text" : "password"} autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
              <button type="button" className="btn small" aria-pressed={show} onClick={() => setShow(!show)}>{show ? "Hide" : "Show"}</button>
            </span>
          </label>
          {err && <div className="notice error" role="alert">{err}</div>}
          <button className="btn primary" disabled={busy}>{busy ? "Signing in..." : "Sign in"}</button>
        </form>
        <section className="login-guide" aria-labelledby="guide-h">
          <h3 id="guide-h">Setting up the harness?</h3>
          <p>Docker or Python venv, connecting a project, keys and accounts, team hosting and every terminal command.</p>
          <div className="login-guide-links">
            <Link to="/docs?lang=en" className="btn">Read the setup guide</Link>
            <Link to="/docs?lang=bn" className="btn" lang="bn">বাংলায় সেটআপ গাইড</Link>
          </div>
        </section>
      </main>
    </div>
  );
}

function Rail() {
  const { me, signOut } = useAuth();
  const reg = useQuery({ queryKey: ["registry"], queryFn: () => get("/integrations/registry/status"), refetchInterval: 60_000 });
  const r = reg.data;
  return (
    <div className="rail">
      <span className="live">
        <span className={`dot ${r?.latest_published ? "" : "off"}`} aria-hidden />
        Live release <b className="mono">{r?.latest_published ?? "none published"}</b>
      </span>
      {r && <span>Signing key {r.signing_key_present ? <span className="hash">{r.signing_key_fingerprint}</span> : <b style={{ color: "var(--signal)" }}>missing</b>}</span>}
      {r && <span>Registry {r.registry_initialised ? "ready" : "not initialised"}{r.remote_configured ? ", remote push on" : ", local only"}</span>}
      <span className="spacer" />
      <span>{me?.user.display_name} <span className="muted">({me?.user.roles.join(", ").replaceAll("_", " ")})</span></span>
      <button className="btn small" onClick={() => signOut()}>Sign out</button>
    </div>
  );
}

function Shell() {
  const { can } = useAuth();
  const location = useLocation();
  const nav = [
    { group: "Policy", items: [
      { to: "/", label: "Overview", end: true },
      { to: "/rules", label: "Rules" },
      { to: "/knowledge", label: "Knowledge" },
      { to: "/packs", label: "Rule packs" },
      { to: "/agents", label: "Agents" },
      { to: "/validators", label: "Validators" },
    ] },
    { group: "Governance", items: [
      { to: "/releases", label: "Releases" },
      { to: "/exceptions", label: "Exceptions" },
      ...(can("audit.read") ? [{ to: "/audit", label: "Audit log" }] : []),
      ...(can("users.manage") ? [{ to: "/users", label: "Users and roles" }] : []),
    ] },
    { group: "Help", items: [{ to: "/docs", label: "Setup guide" }] },
  ];
  return (
    <div className="shell">
      <nav className="nav" aria-label="Main">
        <div className="brand">UESH<small>Engineering and security harness</small></div>
        {nav.map((g) => (
          <div className="nav-group" key={g.group}>
            <span>{g.group}</span>
            {g.items.map((i) => <NavLink key={i.to} to={i.to} end={(i as any).end}>{i.label}</NavLink>)}
          </div>
        ))}
      </nav>
      <div className="main">
        <Rail />
        <main className="content">
          <PageErrorBoundary key={location.pathname}>
          <Routes>
            <Route path="/" element={<Overview />} />
            <Route path="/rules" element={<RulesList />} />
            <Route path="/rules/new" element={<RuleNew />} />
            <Route path="/rules/:id" element={<RuleDetail />} />
            <Route path="/rules/:id/v/:v" element={<RuleDetail />} />
            <Route path="/knowledge" element={<KnowledgeList />} />
            <Route path="/knowledge/new" element={<DocNew />} />
            <Route path="/knowledge/imports" element={<Imports />} />
            <Route path="/knowledge/:id" element={<DocDetail />} />
            <Route path="/knowledge/:id/v/:v" element={<DocDetail />} />
            <Route path="/packs" element={<PacksList />} />
            <Route path="/packs/:key" element={<PackDetail />} />
            <Route path="/packs/:key/v/:v" element={<PackDetail />} />
            <Route path="/agents" element={<AgentsList />} />
            <Route path="/agents/new" element={<AgentNew />} />
            <Route path="/agents/:key" element={<AgentDetail />} />
            <Route path="/agents/:key/v/:v" element={<AgentDetail />} />
            <Route path="/agent" element={<Navigate to="/agents" replace />} />
            <Route path="/validators" element={<ValidatorsPage />} />
            <Route path="/releases" element={<ReleasesList />} />
            <Route path="/releases/:id" element={<ReleaseDetail />} />
            <Route path="/exceptions" element={<ExceptionsPage />} />
            <Route path="/audit" element={<AuditPage />} />
            <Route path="/users" element={<UsersPage />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
          </PageErrorBoundary>
        </main>
      </div>
    </div>
  );
}

function Root() {
  const { me, loading } = useAuth();
  const location = useLocation();
  if (location.pathname === "/docs" || location.pathname.startsWith("/docs/")) return <DocsPage signedIn={!!me} />;
  if (loading) return <Loading />;
  return me ? <Shell /> : <Login />;
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <QueryClientProvider client={qc}>
      <AuthProvider>
        <BrowserRouter>
          <Root />
          <Toaster />
        </BrowserRouter>
      </AuthProvider>
    </QueryClientProvider>
  </StrictMode>,
);
