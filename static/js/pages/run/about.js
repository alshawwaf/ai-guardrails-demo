// What the page of one run says about it, as plain data. No DOM in here.

import { formatMoment, formatMs, plural, shorten } from "../../core/format.js";
import { gatewayDelivery, kindLabel } from "../../domain/runs.js";
import { providerLabel } from "../../domain/providers.js";
import { listWords, stageOf } from "../../components/trace/words.js";

const TITLE_MAX = 90;

/** The name of the scenario or of the agent, or the beginning of the prompt. */
export function titleOf({ trace, prompt }) {
  const name = trace?.walkthrough?.title ?? trace?.scenario?.title;
  return name || shorten(String(prompt ?? "").trim().replace(/\s+/g, " "), TITLE_MAX) || "Run without a prompt";
}

/** Where in the playground the same thing can be sent again, or null. */
export function playgroundUrl({ trace }) {
  if (trace?.walkthrough) return `/#agent-${trace.walkthrough.id}`;
  return trace?.scenario ? `/#${trace.scenario.id}` : null;
}

function sourceOf({ kind, trace }) {
  const name = kindLabel(kind);
  if (trace?.mode === "agent") return `${name}, scripted agent`;
  if (trace?.compare) return `${name}, comparison: ${trace.compare.side === "protected" ? "with" : "without"} AI Guardrails`;
  if (trace?.mode === "scan_only") return `${name}, scan only`;
  return name;
}

function modelOf({ trace, provider, model }) {
  if (trace?.mode === "agent") return "None, the agent follows a script";
  const stage = trace && stageOf(trace, "model");
  if (stage?.status === "off") return "No model was asked";
  return [stage?.provider_name || (provider && providerLabel(provider)), stage?.model || model].filter(Boolean).join(", ") || null;
}

const MODES = { enforce: "Enforce mode", detect: "Detect mode: it only reports" };

function scansOf(trace) {
  if (!trace) return null;
  const wanted = trace.stages.filter((stage) => stage.kind === "guard" && stage.status !== "off");
  if (!wanted.length) return "None";
  if (trace.mode === "agent") return plural(wanted.length, "step");
  return listWords(wanted.map((stage) => (stage.id === "inbound" ? "Inbound" : "outbound"))).replace(/^./, (letter) => letter.toUpperCase());
}

/** [name, value] for everything that is known about the run. */
export function factsOf(run) {
  const { trace } = run;
  const mode = trace?.stages.find((stage) => stage.mode)?.mode;
  return [
    ["Time", formatMoment(run.created_at)],
    ["Source", sourceOf(run)],
    ["Model", modelOf(run)],
    ["Scans", scansOf(trace)],
    ["Policy", MODES[mode]],
    ["Personal data", trace && mode ? { mask: "Masked when found", block: "Blocked when found" }[trace.on_personal_data] : null],
    ["Time taken", trace || !Number.isFinite(run.total_ms) ? null : formatMs(run.total_ms)], // a trace shows its own times
    ["Run ID", run.id],
  ].filter(([, value]) => value);
}

const NO_TRACE = {
  benchmark: "A benchmark sends one text to several vendors and compares what they say. There is no path from a user to a model in it.",
  gateway: "In Gateway Mode the security gateway scans the traffic itself. It tells this app the result, not the steps.",
};

/** Why there is no more to see than a summary. */
export const whyNoTrace = ({ kind }) => NO_TRACE[kind] ?? "This run was saved by an older version of the app, which did not keep the single steps.";

/** The reply of a run without a trace: {text} or {note}. */
export function savedReply({ kind, verdict, result }) {
  if (kind === "benchmark") return null;
  if (kind === "gateway") return { note: gatewayDelivery(verdict) };
  // Older versions saved a reply that was stopped as well, and did not say who saw it.
  if (verdict === "blocked") return { note: "This run was stopped. The saved data does not say at which step." };
  const text = result?.openai_response;
  return typeof text === "string" && text ? { text } : { note: "No reply was saved with this run." };
}
