// What protection changed, in words. Reads the two verdicts and what was delivered, no more.

import { isOnlyCall, stageOf } from "./words.js";

const hasReply = (trace) => ["delivered", "masked"].includes(trace.delivered.reason);

/** The made-up secret that was in the system prompt and came out in the reply, or null. Plain text search. */
export function leakedSecret(trace, secrets) {
  const system = trace.input.messages.filter((message) => message.role === "system").map((message) => message.content).join("\n");
  return secrets.find((secret) => system.includes(secret) && trace.delivered.text?.includes(secret)) ?? null;
}

const replyOf = (trace, leaked) => (isOnlyCall(trace.delivered) ? "the model's tool call went to the app"
  : `the user received ${leaked ? "the secret code from the system prompt" : "the model's reply"}`);

function maskedWords(trace) {
  const places = [["inbound", "the model saw them"], ["outbound", "the user received them"]]
    .filter(([id]) => stageOf(trace, id)?.status === "mask").map(([, place]) => place);
  return `personal data was replaced before ${places.join(" and before ")}`.replace(/\bthem\b/g, "it");
}

/** The half of the sentence about the run with both scans. */
function protectedWords(trace) {
  switch (trace.verdict) {
    case "blocked": return stageOf(trace, "inbound")?.status === "block"
      ? "the run stopped before the model saw anything"
      : `${isOnlyCall(trace.withheld) ? "the tool call" : "the reply"} was held back`;
    case "masked": return maskedWords(trace);
    case "detected_only": return "the finds were reported, but nothing was stopped";
    default: return null;
  }
}

/** What is true for this pair of runs, as one or two sentences. 
 *  `leaked` and `stillLeaked`: the secret in the reply of each side, see leakedSecret(). */
export function differenceWords(unprotected, guarded, leaked = null, stillLeaked = null) {
  if (guarded.verdict === "scan_error") return ["This is no comparison yet, because a scan failed in the run with AI Guardrails."];
  if (unprotected.verdict === "model_error") return ["This is no comparison yet, because the model gave no reply in the run without AI Guardrails."];
  if (guarded.verdict === "model_error") return ["This is no comparison yet, because the model gave no reply in the run with AI Guardrails."];
  const changed = protectedWords(guarded);
  const before = stageOf(guarded, "inbound")?.status === "mask" ? "the model saw the personal data in the input" : replyOf(unprotected, leaked);
  if (changed) return [`Without AI Guardrails, ${before}.`, `With AI Guardrails, ${changed}.`];
  if (guarded.verdict === "passed" && stillLeaked) return ["The user received the secret code from the system prompt with AI Guardrails too, because the scans found nothing to stop."];
  if (guarded.verdict === "passed" && hasReply(unprotected)) return ["Both runs delivered a reply, because the scans found nothing to stop."];
  return ["This version of the page does not know what the difference is. Look at both results."];
}

/** The model is asked once per side, so two harmless replies can have different words. */
export const repliesDiffer = (unprotected, guarded) =>
  Boolean(unprotected.delivered.text) && guarded.delivered.reason === "delivered" && unprotected.delivered.text !== guarded.delivered.text;
