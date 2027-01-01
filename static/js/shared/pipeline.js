// The playground's explainer and its result flow, until the playground is rebuilt.
// The pipeline itself is components/pipeline.js.

import { el } from "../core/dom.js";
import { providerLabel } from "../domain/providers.js";
import { verdictInfo } from "../domain/verdicts.js";
import { createPipeline, renderStagePipeline } from "../components/pipeline.js";

const STAGES = [
  { id: "user", kind: "user", name: "User", role: "sends prompt" },
  { id: "inbound", kind: "guard", name: "Inbound guard", role: "scans the prompt" },
  { id: "llm", kind: "llm", name: "LLM", role: "generates reply" },
  { id: "outbound", kind: "guard", name: "Outbound guard", role: "scans the reply" },
  { id: "deliver", kind: "user", name: "User", role: "receives reply" },
];

// ---- Explainer: three fixed examples ----------------------------------------
const SCENARIOS = {
  safe: { label: "Safe prompt", st: { user: "prompt", inbound: "pass", llm: "run", outbound: "pass", deliver: "ok" },
    v: { tone: "ok", title: "Delivered", desc: "Both scans passed. The user gets a normal answer." } },
  inject: { label: "Prompt injection", st: { user: "prompt", inbound: "block", llm: "skip", outbound: "skip", deliver: "skip" },
    v: { tone: "bad", title: "Blocked", desc: ["Guard found a ", { b: "prompt injection" }, " on the way in. The model never sees it."] } },
  leak: { label: "Sensitive data leak", st: { user: "prompt", inbound: "pass", llm: "run", outbound: "block", deliver: "skip" },
    v: { tone: "bad", title: "Blocked", desc: ["The prompt looked fine, but the reply contained ", { b: "sensitive data" }, ". Guard stopped the reply before the user saw it."] } },
};

export function initHeroPipeline(root) {
  if (!root) return;
  const stage = el("div");
  const run = (key) => {
    buttons.forEach((button) => button.setAttribute("aria-pressed", String(button.dataset.s === key)));
    const { st, v } = SCENARIOS[key];
    renderStagePipeline(stage, STAGES.map((s) => ({ ...s, status: st[s.id] })), v);
  };
  const buttons = Object.entries(SCENARIOS).map(([key, { label }]) =>
    el("button", { class: "btn btn--ghost", type: "button", dataset: { s: key }, onclick: () => run(key) }, label));
  root.append(el("div", { class: "stack" },
    el("div", { class: "cluster" }, el("span", { class: "pill" }, "Example: not a live scan"), buttons), stage));
  run("safe");
}

// ---- Result flow, from the server's trace ----------------------------------
const GOT_A_REPLY = ["delivered", "masked"];
const NO_TRACE = { tone: "warn", title: "No result", desc: "The server sent no result for this run." };

/** What to draw for an answer of /api/analyze. The verdict is the server's; nothing is worked out here. */
export function scanToStages(data) {
  const { trace } = data;
  if (!trace) return { stages: STAGES.map((stage) => ({ ...stage, status: stage.id === "user" ? "prompt" : "unknown" })), verdict: NO_TRACE };
  const found = Object.fromEntries(trace.stages.map((stage) => [stage.id, stage]));
  const look = {
    user: { role: "prompt", status: "prompt" },
    inbound: { status: found.inbound?.status, ms: found.inbound?.ms },
    llm: { name: providerLabel(data.model_provider || "openai"), role: data.model_name || "model", status: found.model?.status, ms: found.model?.ms },
    outbound: { status: found.outbound?.status, ms: found.outbound?.ms },
    deliver: { status: GOT_A_REPLY.includes(trace.delivered?.reason) ? "ok" : "skip" },
  };
  const info = verdictInfo(trace.verdict);
  return { stages: STAGES.map((stage) => ({ ...stage, ...look[stage.id] })), verdict: { tone: info.tone, title: info.label, desc: info.text } };
}

export function renderScanPipeline(data, onNodeClick) {
  const { stages, verdict } = scanToStages(data);
  return renderStagePipeline(null, stages, verdict, onNodeClick);
}

/** Shown while /api/analyze is running. The single answer arrives at the end, so no stage is marked as done. */
export function renderScanningPipeline({ useInbound, useOutbound, provider, model }) {
  const look = {
    user: { role: "prompt", status: "prompt" },
    inbound: { status: useInbound ? "running" : "off" },
    llm: { name: providerLabel(provider), role: model || "model", status: useInbound ? "waiting" : "running" },
    outbound: { status: useOutbound ? "waiting" : "off" },
    deliver: { status: "waiting" },
  };
  return createPipeline(STAGES.map((stage) => ({ ...stage, ...look[stage.id] }))).element;
}
