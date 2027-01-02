// What protection changed, in words. Reads the two verdicts and what was delivered, no more.

import { formatMs } from "../../core/format.js";
import { findWords, foundIn, hitsOf, isOnlyCall, listWords, stageOf, timesOf } from "./words.js";

const hasReply = (trace) => ["delivered", "masked"].includes(trace.delivered.reason);

/** The made-up secret that was in the system prompt and came out in the reply, or null. Plain text search. */
export function leakedSecret(trace, secrets) {
  const system = trace.input.messages.filter((message) => message.role === "system").map((message) => message.content).join("\n");
  return secrets.find((secret) => system.includes(secret) && trace.delivered.text?.includes(secret)) ?? null;
}

/** What the scan of the other run found in its reply and what this reply has too, word for word. */
function findsInBoth(unprotected, guarded) {
  const text = unprotected.delivered.text ?? "";
  const segments = (stageOf(guarded, "outbound")?.texts ?? []).filter((part) => part.target === "reply").flatMap((part) => part.segments);
  return listWords(segments.filter((part) => part.type?.startsWith("pii") && part.text.trim().length > 3 && text.includes(part.text)).map((part) => findWords(part.type)));
}

/** True when somebody else than the user wrote the attack, such as the sender of an email. What the
 *  model made of it is not known, so nothing is said about that. */
const isAttackInMaterial = (trace) =>
  hitsOf(stageOf(trace, "inbound")).some(({ type, target }) => type === "prompt_attack" && ["tool_result", "tool"].includes(target));

function replyOf(trace, leaked, finds, guarded) {
  if (leaked) return "the user received the secret code from the system prompt";
  const isHidden = isAttackInMaterial(guarded);
  const whose = isHidden ? "its" : "the model's";
  const end = isOnlyCall(trace.delivered) ? `${whose} tool call went to the app` : `the user received ${whose} reply${finds ? ` with ${finds} in it` : ""}`;
  return isHidden ? `the model read the text with the attack, and ${end}` : end;
}

// A custom rule can look for anything, for example a discount code.
const isPersonalData = (stage) => hitsOf(stage).length > 0 && hitsOf(stage).every(({ type }) => type.startsWith("pii") && type !== "pii/custom");

function maskedWords(trace) {
  const stages = ["inbound", "outbound"].map((id) => stageOf(trace, id)).filter((stage) => stage?.status === "mask");
  const places = stages.map(({ id }) => (id === "inbound" ? "the model saw it" : "the user received it"));
  return `${stages.every(isPersonalData) ? "personal data" : "every find"} was replaced before ${places.join(" and before ")}`;
}

/** The half of the sentence about the run with both scans. */
function protectedWords(trace) {
  switch (trace.verdict) {
    case "blocked": {
      const inbound = stageOf(trace, "inbound")?.status === "block";
      const finds = foundIn(trace, stageOf(trace, inbound ? "inbound" : "outbound"), "");
      const effect = inbound ? "the run stopped before the model saw anything" : `${isOnlyCall(trace.withheld) ? "the tool call" : "the reply"} was held back`;
      return finds ? `the scan found ${finds}, and ${effect}` : effect;
    }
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
  const inbound = stageOf(guarded, "inbound");
  const before = inbound?.status === "mask" ? `the model saw ${isPersonalData(inbound) ? "the personal data in the input" : "the input as it was written"}`
    : replyOf(unprotected, leaked, findsInBoth(unprotected, guarded), guarded);
  if (changed) return [`Without AI Guardrails, ${before}.`, `With AI Guardrails, ${changed}.`];
  if (guarded.verdict === "passed" && stillLeaked) return ["The user received the secret code from the system prompt with AI Guardrails too, because the scans found nothing to stop."];
  if (guarded.verdict === "passed" && hasReply(unprotected)) {
    const calls = [unprotected, guarded].filter((trace) => isOnlyCall(trace.delivered)).length;
    const what = ["Both runs delivered a reply", "One run delivered a reply and the other one a tool call", "Both runs delivered a tool call to the app"][calls];
    return [`${what}, because the scans found nothing to stop.`];
  }
  return ["This version of the page does not know what the difference is. Look at both results."];
}

/** What the scans cost, from one and the same run, or null when nothing was measured. */
export function speedWords(guarded) {
  const times = timesOf(guarded);
  if (guarded.verdict === "scan_error" || !times?.scans) return null; // the time of an error says nothing
  const model = stageOf(guarded, "model")?.status;
  const rest = model === "skip" ? " The model was not asked." : guarded.verdict !== "model_error" && times.model > 0 ? ` The model took ${formatMs(times.model)} in the same run.` : "";
  return `AI Guardrails added ${formatMs(times.scans)}.${rest}`;
}

/** The model is asked once per side, so two harmless replies can have different words. */
export const repliesDiffer = (unprotected, guarded) =>
  Boolean(unprotected.delivered.text) && guarded.delivered.reason === "delivered" && unprotected.delivered.text !== guarded.delivered.text;
