// What the quick view says about one run. The trace of a run is described in the API docs under
// /api/runs/<id>. Runs of the benchmark, of Gateway Mode and of older versions have none.

import { stageLook } from "../../components/pipeline.js";

const STAGES = { inbound: "Prompt scan", model: "Model", outbound: "Reply scan" };
const PLACES = {
  prompt: "In the prompt", reply: "In the reply", tool_result: "In a tool result or document",
  tool: "In a tool definition", history: "Earlier in the conversation", system: "In the system prompt",
};

/** What was found, by place: [{place, types}]. Without a trace nobody knows the place. */
export function findings(run) {
  if (!run.trace) return run.attack_vectors?.length ? [{ place: null, types: run.attack_vectors }] : [];
  const places = new Map();
  for (const stage of run.trace.stages) {
    for (const hit of stage.detectors || []) {
      if (!hit.detected) continue;
      if (!places.has(hit.target)) places.set(hit.target, new Set());
      places.get(hit.target).add(hit.type);
    }
  }
  return [...places].map(([target, types]) => ({ place: PLACES[target] || null, types: [...types] }));
}

/** The stages that took time or were meant to, each with its place on a common time line in percent. */
export function timing(run) {
  const stages = (run.trace?.stages || []).filter((stage) => stage.status !== "off");
  const sum = stages.reduce((total, stage) => total + (stage.ms || 0), 0);
  let start = 0;
  return stages.map((stage) => {
    const width = sum ? (100 * (stage.ms || 0)) / sum : 0;
    const row = { name: stageName(run.trace, stage), look: stageLook(stage), ms: stage.ms, start, width };
    start += width;
    return row;
  });
}

function stageName(trace, stage) {
  const step = (trace.steps || []).find((candidate) => candidate.stage_id === stage.id);
  return step ? `Step ${step.number}` : STAGES[stage.id] || stage.id;
}

/** The prompt as the model got it, when something in it was masked: [{text, masked}], else null. */
export function maskedPrompt(run) {
  const inbound = run.trace?.stages.find((stage) => stage.id === "inbound" && stage.status === "mask");
  const text = inbound?.texts?.find((candidate) => candidate.target === "prompt");
  if (!text?.segments.some((part) => part.replacement)) return null;
  return text.segments.map((part) => ({ text: part.replacement ?? part.text, masked: Boolean(part.replacement) }));
}

const NOTHING = {
  blocked_inbound: "Nothing. The prompt was stopped before the model saw it.",
  blocked_outbound: "Nothing. The model wrote a reply, and the reply scan stopped it. The page of this run has the text.",
  scan_error: "Nothing. A scan failed, so the run was stopped.",
  model_error: "Nothing. The model did not answer.",
  scan_only: "No model was asked. This run only scanned the text.",
};

// A gateway run has no reply in the logs. Without one, its result says so.
const GATEWAY = {
  blocked: "Nothing from the model. The gateway stopped the prompt.",
  model_error: "Nothing. The request got no answer.",
};

/**
 * What the user received.
 * @returns {{segments?: {text: string, masked: boolean}[], note?: string}} the text, a sentence, or both
 */
export function delivery(run) {
  const { trace } = run;
  if (run.kind === "gateway") return { note: GATEWAY[run.verdict] || "The reply. Gateway Mode does not save its text." };
  if (trace?.mode === "agent") return agentDelivery(trace);
  if (trace) {
    const { reason, segments = [], tool_calls: calls = [] } = trace.delivered || {};
    if (Object.hasOwn(NOTHING, String(reason))) return { note: NOTHING[reason] };
    const asked = calls.length ? `The model asked for a tool: ${calls.map((call) => call.function?.name || "unknown").join(", ")}.` : undefined;
    return segments.length ? { segments, note: asked } : { note: asked || "The reply was empty." };
  }
  if (run.verdict === "blocked") return { note: "Nothing was delivered. This run was saved by an older version, which does not say at which step it was stopped." };
  const reply = run.result?.openai_response;
  return typeof reply === "string" && reply ? { segments: [{ text: reply, masked: false }] } : { note: "No reply was saved with this run." };
}

function agentDelivery(trace) {
  const stopped = trace.steps?.find((step) => ["stopped", "failed"].includes(step.state));
  if (!stopped) return { note: "This is an agent at work, step by step. No step was stopped." };
  return { note: [`Stopped at step ${stopped.number} of ${trace.steps.length}: ${stopped.title}.`, stopped.effect].filter(Boolean).join(" ") };
}

const VENDOR_STATES = {
  detected: { label: "Found a threat", tone: "warn", icon: "alert" },
  passed: { label: "Found nothing", tone: "ok", icon: "check" },
  not_covered: { label: "Not covered", tone: "neutral", icon: "off" },
  not_set_up: { label: "Not set up", tone: "neutral", icon: "off" },
  failed: { label: "Failed", tone: "warn", icon: "error", failed: true },
};

/** How the state of a product in a benchmark is shown. */
export const vendorLook = (state) => VENDOR_STATES[state] || { label: "Unknown", tone: "warn", icon: "help", failed: true };
