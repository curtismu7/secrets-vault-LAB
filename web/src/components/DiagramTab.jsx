import { useEffect, useMemo, useState } from "react";
import PatternDiagram from "./PatternDiagram";
import { getJson } from "../api";

const NAMES = [["vault-request-time", "Injected at request time"], ["secret-store-no-copy", "Governed read, no copy"]];

/** C1 (spec #742): the engine's hops are platform/vault calls; each hop's request-URL scheme maps to
 * the diagram box that plays that role. The two diagrams have different boxes, so the map is per
 * diagram name; a hop whose scheme maps nowhere on the shown diagram draws nothing. Verdict: the hop's own. */
const URL_BOX = {
  "vault-request-time": [
    [/^https:\/\/gateway\.example|^gateway:\/\//, "gw"],   // the agent's call, and the gateway's own ops
    [/^key:\/\//, "key"],                                  // the key provider resolve
    [/^policy:\/\//, "pol"],                               // the policy engine check
    [/^https:\/\//, "vault"],                              // the backend call with the injected credential
    [/^vault:\/\//, "vault"],                              // the in-process seal/unseal
  ],
  "secret-store-no-copy": [
    [/^vault:\/\//, "priv"],                               // the governed seal/unseal (the Privilege box)
    [/^key:\/\//, "prov"],                                 // the provider resolve
    [/^policy:\/\//, "pol"],                               // the policy check
    [/^https:\/\/gateway\.example|^gateway:\/\//, "cons"], // the caller going through the gateway
  ],
};

export function hopBox(h, diagramName) {
  const url = typeof h?.request === "object" ? String(h.request?.url ?? "") : String(h?.request ?? "").split("\n")[0];
  for (const [re, box] of URL_BOX[diagramName] ?? []) if (re.test(url)) return box;
  return null;
}

export function hopCalls(hops, diagramName) {
  if (!Array.isArray(hops)) return [];
  return hops
    .map((h) => {
      const box = hopBox(h, diagramName);
      return box ? { box, hop: { title: h.label, fact: h.label, verdict: h.verdict ?? "ok", request: h.request, response: h.response } } : null;
    })
    .filter(Boolean);
}

// Diagrams are diagram-studio/1 data loaded by name from the server (rule 17); nothing is drawn from hand-built nodes here.
export default function DiagramTab({ vertical, resetSignal, last = null }) {
  const [pattern, setPattern] = useState(null);
  const [error, setError] = useState(null);
  const [name, setName] = useState("vault-request-time");
  useEffect(() => {
    let live = true; // a late answer for a diagram or vertical the visitor has already left is dropped
    setPattern(null); setError(null);
    getJson(`/api/diagram?vertical=${encodeURIComponent(vertical)}&name=${name}`).then((j) => { if (live) setPattern(j); }, (e) => { if (live) setError(e.message); });
    return () => { live = false; };
  }, [vertical, name]);
  // The engine's last-run hops ride on the first free arrow leaving the box that plays their role (C1).
  const withHops = useMemo(() => {
    if (!pattern) return null;
    const calls = hopCalls(last?.hops, name);
    if (!calls.length) return pattern;
    const steps = pattern.steps.map((st) => ({ ...st }));
    for (const c of calls) {
      for (const st of steps) if (st.from === c.box && !st.hop) { st.hop = c.hop; break; }
    }
    return { ...pattern, steps };
  }, [pattern, last, name]);
  return (
    <>
      <div className="seg" role="group" aria-label="Diagram">
        {NAMES.map(([id, label]) => <button key={id} type="button" aria-pressed={name === id} onClick={() => setName(id)} data-testid={`dg-${id}`}>{label}</button>)}
      </div>
      {error ? <p className="field-error" role="alert">Could not load the diagram ({error}).</p> : withHops ? <PatternDiagram key={name} pattern={withHops} resetSignal={resetSignal} /> : <p className="muted">Loading...</p>}
    </>
  );
}
