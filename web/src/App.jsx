import { useCallback, useEffect, useState } from "react";
import ShelfLink from "./components/ShelfLink";
import VerifyMark from "./components/VerifyMark.jsx";
import TopMenu, { applyFontSize } from "./top-menu/TopMenu.jsx";
import VaultTab from "./components/VaultTab";
import InjectionTab from "./components/InjectionTab";
import StoresTab from "./components/StoresTab";
import GovernanceTab from "./components/GovernanceTab";
import DiagramTab from "./components/DiagramTab";
import TalkTrack from "./components/TalkTrack";
import PrivilegeCheck from "./privilege-check/PrivilegeCheck.jsx";
import RunObs from "./components/RunObs";
import TalkTrackDialog from "./talk-track/TalkTrackDialog.jsx";
import ModeModal from "./mode-modal/ModeModal.jsx";
import HelpDialog from "./help-dialog/HelpDialog.jsx";
import { HELP_SECTIONS } from "./helpContent";
import LastAction from "./components/LastAction";
import ClockBar from "./components/ClockBar";
import ScenarioBar from "./components/ScenarioBar";
import ErrorBoundary from "./components/ErrorBoundary";
import useLab from "./hooks/useLab";
import { getJson, resetWorkspace, setMode } from "./api";
import { setActor } from "./workspace";

export const TABS = [
  { id: "vault", label: "User Vault" },
  { id: "injection", label: "Request-time injection" },
  { id: "stores", label: "Secret Stores" },
  { id: "governance", label: "Governance" },
  { id: "diagram", label: "Diagram" },
  { id: "talk", label: "Talk track" },
];
// Real-or-mock modal (shared mode-modal): it replaces the long simulation banner. The lab's own "Live" (a local engine and five mock secret managers,
// still a simulation) maps to the modal's REAL; the line says so. Both lines keep the claim label that the old banner carried on every tab: each tab
// also keeps its own claim tag (ClaimTag). The REAL line must not say the gateway card cannot reach a gateway: netguard refuses only non-loopback hosts, so the
// Privilege gateway card can reach a gateway running on this machine (127.0.0.1 or localhost) and no other (server/test/netguardGateway.test.js pins it). The modal shows nothing (mode null) until the mode is known.
export const MODE_LINES = {
  mock: "Simulated: read-only tables generated from the lab's own vault and secret-store engine; no real secret manager, key service, gateway, backend or tenant is touched, and every credential is a lab mock. Every product claim is a Ping release claim, UNVERIFIED on our tenant.",
  real: "Live, and still a simulation: a local vault with real AES-256-GCM, five mock secret managers and a lab clock you move; nothing leaves this machine, so the Privilege gateway card reaches only a gateway on 127.0.0.1 or localhost and a remote one is blocked. Every product claim is a Ping release claim, UNVERIFIED on our tenant; use lab mock values only.",
};
const PRESENTER_TALK = { vault: ["say-first", "own-vault", "no-override", "encrypted", "safe-editing", "staged-delete", "bounded"], injection: ["request-time", "slide-36"], stores: ["stores"], governance: ["governed", "no-copy", "resync"], diagram: ["why-user-vault", "why-secret-store"] };
const MODE_KEY = "svl.mode";
const THEME_KEY = "svl.theme";
const THEMES = ["auto", "light", "dark"];
function initialTheme() {
  try { const t = localStorage.getItem(THEME_KEY); if (THEMES.includes(t)) return t; } catch { /* storage blocked */ }
  return "auto";
}
const FONT_KEY = "svl.font";
function initialFontStep() {
  try { const f = localStorage.getItem(FONT_KEY); return ["S", "M", "L"].includes(f) ? f : "M"; } catch { return "M"; }
}
const LIVE_TABS = ["vault", "injection", "stores", "governance"];

const tabFromHash = () => { const h = window.location.hash.replace("#", ""); return TABS.some((t) => t.id === h) ? h : "vault"; };
const savedMode = () => { try { const m = window.localStorage.getItem(MODE_KEY); return m === "live" || m === "mock" ? m : null; } catch { return null; } };
const rosterOf = (c) => [[c.castUser, "user"], [c.castUser2, "user"], [c.castAdmin, "admin"], [c.castAuditor, "auditor"], [c.castSupport, "support"]];

export default function App() {
  const [vertical, setVertical] = useState("airlines");
  const [talkOpen, setTalkOpen] = useState(false);
  const [helpOpen, setHelpOpen] = useState(false);
  const [story, setStory] = useState(null);
  const [mode, setModeState] = useState(null);
  const [infoFailed, setInfoFailed] = useState(false); // /api/info failed: the page falls back to mock for its data, but the modal shows no label (a wrong label is worse than none)
  const [scenarioId, setScenarioId] = useState(null);
  const [actor, setActorState] = useState(null);
  const [error, setError] = useState(null);
  const [tab, setTab] = useState(tabFromHash());
  const [presenter, setPresenter] = useState(false);
  const [resetSignal, setResetSignal] = useState(0);
  const [resetMsg, setResetMsg] = useState("");
  const [theme, setTheme] = useState(initialTheme);
  const [fontStep, setFontStep] = useState(initialFontStep);
  const [infoVersion, setInfoVersion] = useState(null);
  // Rule 27: where the page's gateway check (the card in Live) is, so the run panel asks for THAT check's record and never shows an older one.
  const [check, setCheck] = useState({ phase: "checking" });

  useEffect(() => { getJson("/api/info").then((i) => setInfoVersion(i.version || null)).catch(() => setInfoVersion(null)); }, []);

  useEffect(() => { if (theme === "auto") delete document.documentElement.dataset.theme; else document.documentElement.dataset.theme = theme; }, [theme]);
  useEffect(() => {
    applyFontSize(fontStep);
    try { localStorage.setItem(FONT_KEY, fontStep); } catch { /* not remembered */ }
  }, [fontStep]);
  // Nothing is loaded in Live until the person belongs to the roster of the vertical being shown: a stale person from the previous vertical would be a
  // spurious 401 (and a flash of an error). The story of the new vertical sets the person, and only then does the first request go out.
  const storyReady = !!story && story.vertical === vertical;
  const actorOk = storyReady && rosterOf(story.cast).some(([id]) => id === actor);
  setActor(mode === "live" && actorOk ? actor : null);
  const lab = useLab({ mode, vertical, scenario: scenarioId, actor: actorOk ? actor : null });

  useEffect(() => { getJson("/api/info").then((i) => setModeState((m) => m || savedMode() || i.mode), () => { setInfoFailed(true); setModeState((m) => m || savedMode() || "mock"); }); }, []);
  useEffect(() => {
    let live = true; // a late story for a vertical the visitor has already left is dropped
    getJson(`/api/story?vertical=${encodeURIComponent(vertical)}`).then((j) => { if (live) { setStory(j); setError(null); setActorState((a) => (rosterOf(j.cast).some(([id]) => id === a) ? a : j.cast.castUser)); } }, (e) => { if (live) setError(e.message); });
    return () => { live = false; };
  }, [vertical]);
  useEffect(() => {
    const on = () => setTab(tabFromHash());
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  const applyMode = (m) => { setInfoFailed(false); setModeState(m); setCheck({ phase: "checking" }); try { window.localStorage.setItem(MODE_KEY, m); } catch { /* storage blocked */ } };
  const onCheck = useCallback((next) => setCheck(next.phase === "done" ? { phase: "done", runId: next.runId || null } : { phase: next.phase, reason: next.reason }), []);
  // Rule 19: the Mock/Real toggle POSTs the source to the server's runtime mode, then reloads the page's data.
  // A refusal (the 409 body) is data, not an exception; it is shown where the reset note is shown.
  const switchSource = useCallback(async (source) => {
    const next = source === "real" ? "live" : "mock";
    if (next === mode) return;
    const r = await setMode(source);
    if (!r.ok) { setResetMsg(r.body?.detail || r.body?.message || `Could not switch to ${source}.`); return; }
    applyMode(next);
    setResetSignal((n) => n + 1);
    await lab.reload(next === "real" ? "live" : "mock");
  }, [mode, lab.reload]); // eslint-disable-line react-hooks/exhaustive-deps
  const pickTheme = (next) => {
    try { if (next === "auto") localStorage.removeItem(THEME_KEY); else localStorage.setItem(THEME_KEY, next); } catch { /* not remembered */ }
    setTheme(next);
  };
  const select = (id) => { setTab(id); try { window.history.replaceState(null, "", `#${id}`); } catch { /* ignore */ } };

  useEffect(() => {
    const on = (e) => {
      if (e.target && /^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName)) return;
      if (e.key === "p" || e.key === "P") setPresenter((v) => !v);
      else if (e.key === "Escape") setPresenter(false);
    };
    window.addEventListener("keydown", on);
    return () => window.removeEventListener("keydown", on);
  }, []);

  // Reset: the server clears this workspace's engines (vault, inventory, providers, audit and the clock); the diagram goes back in place; the view reloads.
  const reset = useCallback(async () => {
    const ok = await resetWorkspace().catch(() => false);
    setResetSignal((n) => n + 1);
    await lab.reload();
    setResetMsg(ok ? "Reset: your workspace's vault, secret inventory, grants, audit trail and the lab clock are back to the start, and the diagram is back in place." : "Reset failed on the server; the view was reloaded.");
  }, [lab.reload]); // eslint-disable-line react-hooks/exhaustive-deps

  const ready = story && mode && lab.state;
  const props = { story, mode, vertical, lab };
  const roster = story ? rosterOf(story.cast) : [];
  return (
    <div className={`app${presenter ? " app--presenter" : ""}`}>
      <header className="shell-bar">
        <span className="shell-brand">
          <span className="shell-logo" aria-hidden="true">SV</span>
          <h1>Secrets Vault LAB</h1>
          <span className={`shell-badge${mode === "live" ? " shell-badge--live" : ""}`} data-testid="mode" title={mode === "live" ? "Mode: live (local engine, loopback)" : mode === "mock" ? "Mode: mock (tables)" : "Mode: loading"}>{mode === "live" ? "Live" : mode === "mock" ? "Mock" : "..."}</span>
        </span>
        <nav className="shell-nav" aria-label="Lab sections">
          {TABS.map((t) => (
            <a key={t.id} href={`#${t.id}`} aria-current={tab === t.id ? "page" : undefined}
              onClick={(e) => { e.preventDefault(); select(t.id); }}>{t.label}</a>
          ))}
        </nav>
        <TopMenu
          mode={{ value: mode === "live" || mode === "real" ? "real" : "mock", onChange: switchSource, realAvailable: true }}
          vertical={{ value: vertical, onChange: setVertical, options: story ? story.verticals : ["airlines"] }}
          theme={{ value: theme, onChange: pickTheme }}
          fontSize={{ value: fontStep, onChange: setFontStep }}
          present={{ active: presenter, onToggle: () => setPresenter((v) => !v), label: "Presenter (P)" }}
          talkTrack={{ active: talkOpen, onToggle: () => setTalkOpen((v) => !v) }}
          help={{ onClick: () => setHelpOpen(true), title: "What this lab is, and what is simulated" }}
          version={infoVersion}
          onReset={reset}
        >
          <ShelfLink />
          <VerifyMark id="secrets-vault-lab" />
        </TopMenu>
      </header>
      <main className="page">
        {mode === "live" && (
          // The card starts a check when it opens and on its own button; the panel below waits for it (a click anywhere in the card that is a button counts).
          <div onClickCapture={(e) => { if (e.target.closest?.("button")) setCheck({ phase: "checking" }); }}>
            <PrivilegeCheck onResult={onCheck} />
          </div>
        )}
        {(error || lab.error) && <p className="app-error" role="alert">Could not load the lab ({error || lab.error}). Is the server running?</p>}
        <p className="sr-only" role="status" aria-live="polite">{resetMsg}</p>
        {!presenter && story && (
          <div className="page-head">
            <p className="page-head__intro">{story.intro}</p>
            <label className="inline">Acting as{" "}
              <select value={mode === "live" ? (actorOk ? actor : "") : lab.scenario?.actor || ""} disabled={mode !== "live" || !actorOk} onChange={(e) => setActorState(e.target.value)} data-testid="actor">
                {(mode === "live" ? roster : roster.filter(([id]) => id === lab.scenario?.actor)).map(([id, role]) => <option key={id} value={id}>{id} ({role})</option>)}
              </select>
            </label>
          </div>
        )}
        <div id={`panel-${tab}`}>
          {error || lab.error ? null : !ready ? <p className="muted">Loading...</p> : (
            <ErrorBoundary key={`${vertical}|${mode}|${actorOk ? actor : "-"}|${tab}`}>
              {mode === "mock" && LIVE_TABS.includes(tab) && <ScenarioBar lab={lab} scenarioId={scenarioId} setScenarioId={setScenarioId} />}
              {mode === "live" && LIVE_TABS.includes(tab) && <ClockBar state={lab.state} lab={lab} />}
              {presenter && tab !== "talk" && (
                <aside className="presenter-say" data-testid="presenter-say" aria-label="Talk track">
                  {story.talkTrack.filter((t) => (PRESENTER_TALK[tab] || []).includes(t.id)).map((t) => <p key={t.id}><strong>{t.title}.</strong> {t.say}</p>)}
                </aside>
              )}
              {tab === "vault" && <VaultTab {...props} />}
              {tab === "injection" && <InjectionTab {...props} />}
              {tab === "stores" && <StoresTab {...props} />}
              {tab === "governance" && <GovernanceTab {...props} />}
              {tab === "diagram" && <DiagramTab vertical={vertical} resetSignal={resetSignal} last={lab.last} />}
              {tab === "talk" && <TalkTrack talk={story.talkTrack} />}
              {mode === "live" && LIVE_TABS.includes(tab) && <LastAction last={lab.last} />}
              {LIVE_TABS.includes(tab) && <RunObs source={mode === "live" ? "real" : "mock"} vertical={vertical} scenarioId={lab.scenario?.id} check={check} />}
            </ErrorBoundary>
          )}
        </div>
      </main>
      <ModeModal mode={mode && !infoFailed ? (mode === "live" || mode === "real" ? "real" : "mock") : null} lines={MODE_LINES} suppress={!mode} storageKey="svl-mode" />
      <TalkTrackDialog isOpen={talkOpen} onClose={() => setTalkOpen(false)} talk={story?.talkTrack ?? []} />
      <HelpDialog isOpen={helpOpen} onClose={() => setHelpOpen(false)} sections={HELP_SECTIONS} docsUrl="https://github.com/curtismu7/secrets-vault-LAB#readme" />
    </div>
  );
}
