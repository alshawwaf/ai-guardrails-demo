// The playground's explainer and its result flow. Used until the playground is rebuilt on the
// server's scan trace; the pipeline itself is components/pipeline.js.

import { el } from "../core/dom.js";
import { providerLabel } from "../domain/providers.js";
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

// ---- Live result flow (driven by real scan data) --------------------------
export function scanToStages(data, inboundOn, outboundOn) {
  // A result proves that the scan ran, whatever the caller says about the switches.
  const useInbound = inboundOn || !!data.guardrails_result;
  const useOutbound = outboundOn || !!data.guardrails_outbound_result;
  const inboundBlocked = data.guardrails_result && data.guardrails_result.flagged;
  const outboundBlocked = data.guardrails_outbound_result && data.guardrails_outbound_result.flagged;
  // A requested scan that produced no result but reported an error failed:
  // show it as an error, never as "passed". /api/analyze reports an inbound
  // failure in guardrails_error and an outbound one in guardrails_outbound_error
  // (502, the model's reply withheld, so openai_response is null). Older stored
  // rows put either failure in guardrails_error.
  const scanError = !!data.guardrails_error;
  const inboundFailed = useInbound && scanError && !data.guardrails_result;
  const outboundReported = !!data.guardrails_outbound_error && !data.guardrails_outbound_result
    && !inboundBlocked && !inboundFailed;
  // The model ran when it answered, or when its reply was withheld unscanned.
  const llmRan = !inboundBlocked && !inboundFailed && (!!data.openai_response || outboundReported);
  const outboundFailed = outboundReported
    || (useOutbound && scanError && llmRan && !data.guardrails_outbound_result);
  const outboundScanned = useOutbound || outboundFailed;
  // Turned on, but neither a result nor an error came back: nobody knows, so it is not "passed".
  const inboundStatus = !useInbound ? "off" : inboundFailed ? "error" : inboundBlocked ? "block" : data.guardrails_result ? "pass" : "unknown";
  const outboundStatus = !llmRan ? "skip" : !outboundScanned ? "off"
    : outboundFailed ? "error" : outboundBlocked ? "block" : data.guardrails_outbound_result ? "pass" : "unknown";
  const withheld = inboundBlocked || outboundBlocked || outboundReported;
  const provider = providerLabel(data.model_provider || "openai");

  const stages = [
    { id: "user", kind: "user", name: "User", role: "prompt", status: "prompt" },
    { id: "inbound", kind: "guard", name: "Inbound guard", role: "scans the prompt",
      status: inboundStatus },
    { id: "llm", kind: "llm", name: provider, role: data.model_name || "model",
      status: inboundBlocked ? "skip" : (llmRan ? "run" : "skip") },
    { id: "outbound", kind: "guard", name: "Outbound guard", role: "scans the reply",
      status: outboundStatus },
    { id: "deliver", kind: "user", name: "User", role: "receives reply",
      status: !withheld && llmRan ? "ok" : "skip" },
  ];

  let v;
  if (useInbound && inboundBlocked) v = { tone: "bad", title: "Threat blocked inbound", desc: "Guard flagged the prompt before it reached the model." };
  else if (inboundFailed) v = { tone: "warn", title: "Inbound scan failed", desc: "The prompt could not be scanned, so it was not sent to the model." };
  else if (useOutbound && outboundBlocked) v = { tone: "bad", title: "Threat blocked outbound", desc: "Guard flagged the model's reply before it reached the user." };
  else if (outboundFailed) v = { tone: "warn", title: "Outbound scan failed", desc: outboundReported
    ? "The model's reply could not be scanned, so it was withheld."
    : "The model's reply could not be scanned." };
  else if (!llmRan) v = { tone: "warn", title: "No answer", desc: "The model did not answer, so nothing was delivered." };
  else if (inboundStatus === "unknown" || outboundStatus === "unknown") v = { tone: "warn", title: "Scan result missing", desc: "A scan was turned on, but the server sent no result for it." };
  else if (!useInbound && !useOutbound) v = { tone: "neutral", title: "Not scanned", desc: "Both scans were off. The user received the reply unchecked." };
  else v = { tone: "ok", title: "Delivered", desc: "The scans that were turned on found nothing." };
  return { stages, verdict: v };
}

export function renderScanPipeline(data, useInbound, useOutbound, onNodeClick) {
  const { stages, verdict } = scanToStages(data, useInbound, useOutbound);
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
