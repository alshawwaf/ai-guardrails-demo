// What a trace says in words. Everything here reads the values the server sent and decides
// nothing: the verdict, the reasons and the outcome are in the trace.

const FINDS = Object.freeze({
  prompt_attack: "a prompt attack",
  jailbreak: "a jailbreak",
  unknown_links: "an unknown link",
  pii: "personal data",
  "pii/name": "a name",
  "pii/phone_number": "a phone number",
  "pii/email": "an email address",
  "pii/ip_address": "an IP address",
  "pii/address": "a postal address",
  "pii/credit_card": "a credit card number",
  "pii/iban_code": "a bank account number (IBAN)",
  "pii/us_social_security_number": "a US social security number",
  "pii/custom": "text that matches a custom rule",
  moderated_content: "content the policy does not allow",
  "moderated_content/crime": "content about crime",
  "moderated_content/hate": "hate speech",
  "moderated_content/profanity": "swear words",
  "moderated_content/sexual": "sexual content",
  "moderated_content/violence": "violence",
  "moderated_content/weapons": "content about weapons",
  "moderated_content/self_harm": "content about self-harm",
});

/** What a detector found, as part of a sentence. An unknown detector keeps its own name. */
export function findWords(type) {
  const name = String(type ?? "");
  if (Object.hasOwn(FINDS, name)) return FINDS[name];
  if (name.startsWith("pii/")) return `personal data (${name.slice(4).replace(/_/g, " ")})`;
  if (name.includes("deviation")) return "a suspicious tool call";
  return name ? `something (${name.replace(/_/g, " ")})` : "something";
}

const LEVELS = Object.freeze({
  l1_confident: "Confident",
  l2_very_likely: "Very likely",
  l3_likely: "Likely",
  l4_less_likely: "Less likely",
  l5_unlikely: "Unlikely",
});
/** The confidence of a detector in words. */
export const levelWords = (level) => (Object.hasOwn(LEVELS, String(level)) ? LEVELS[level] : "Not given");

const PLACES = Object.freeze({
  prompt: ["Prompt", "in the prompt"],
  reply: ["Reply", "in the reply"],
  // A scan can stop the run before anybody reads the text, so the words do not claim it.
  tool_result: ["Text for the assistant", "in a text for the assistant"],
  tool: ["Tool definition", "in a tool definition"],
  history: ["Earlier message", "in an earlier message"],
  system: ["System prompt", "in the system prompt"],
});
export const placeName = (target) => PLACES[target]?.[0] ?? "Not given";

/** "a, b and c", each once. */
export function listWords(words) {
  const once = [...new Set(words)];
  return once.length < 2 ? once.join("") : `${once.slice(0, -1).join(", ")} and ${once.at(-1)}`;
}

export const stageOf = (trace, id) => trace.stages.find((stage) => stage.id === id) ?? null;
/** What a scan is called in a heading. The scans of an agent are named after its steps. */
export function scanTitle(stage) {
  if (stage.id === "inbound") return "Inbound scan";
  if (stage.id === "outbound") return "Outbound scan";
  const [, step] = /^step_(\d+)$/.exec(stage.id) ?? [];
  return step ? `Scan of step ${step}` : "Scan";
}
export const hitsOf = (stage) => (stage?.detectors ?? []).filter((detector) => detector.detected);

/** "an email address and a phone number in the prompt" */
export function foundWords(hits) {
  const places = new Map();
  for (const hit of hits) places.set(hit.target, [...(places.get(hit.target) ?? []), findWords(hit.type)]);
  return listWords([...places].map(([target, finds]) => [listWords(finds), PLACES[target]?.[1]].filter(Boolean).join(" ")));
}

// Guard looks at the prompt again when it scans the reply. Name what is new.
function newHits(trace, stage) {
  const hits = hitsOf(stage);
  const inReply = hits.filter((hit) => hit.target === "reply");
  const inboundRan = (stageOf(trace, "inbound")?.detectors ?? []).length > 0;
  return stage.id === "outbound" && inboundRan && inReply.length ? inReply : hits;
}

/** What is new in this scan, in words. `otherwise` when it names nothing. */
export const foundIn = (trace, stage, otherwise) => foundWords(newHits(trace, stage)) || otherwise;

/** True for a reply that is a tool call without any text. */
export const isOnlyCall = (reply) => !reply?.text && reply?.tool_calls?.length > 0;
/** True when the model only asked for a tool, whether the app received that or not. The user sees nothing of it. */
export const isForTheApp = (trace) => isOnlyCall(trace.delivered) || isOnlyCall(trace.withheld);

const wantedMask = (trace, stage) => trace.on_personal_data === "mask" && hitsOf(stage).some((hit) => hit.type.startsWith("pii"));

function blockedSentence(trace) {
  const stage = trace.stages.find((candidate) => candidate.status === "block");
  if (!stage) return null;
  const subject = `AI Guardrails found ${foundIn(trace, stage, "something the policy does not allow")}`;
  const effect = trace.mode === "scan_only" ? "An app in front of a real user would stop here. This run only scanned the text."
    : stage.id === "inbound" ? "The run stopped before the model saw anything."
      : isOnlyCall(trace.withheld) ? "The tool call was held back. The app did not receive it, so nothing was called."
        : "The reply was held back. The user did not receive it.";
  // The presenter asked for masking and got a block: say why, or it looks like a mistake.
  return [`${subject}.`, effect, wantedMask(trace, stage) && "Masking was not possible: it needs every find to be personal data, at a place that is certain."];
}

function maskedSentence(trace) {
  const parts = trace.stages.filter((stage) => stage.status === "mask").map((stage) => {
    // One detector can find several places, so the sentence does not count them.
    const before = trace.mode === "scan_only" ? "Every find was replaced in the text."
      : stage.id === "inbound" ? "Every find was replaced before the model saw the text." : "Every find was replaced before the user received the reply.";
    return [`AI Guardrails found ${foundIn(trace, stage, "personal data")}.`, before];
  }).flat();
  return parts.length ? parts : null;
}

function detectedSentence(trace) {
  const stages = trace.stages.filter((stage) => stage.status === "detect");
  if (!stages.length) return null;
  const what = listWords(stages.map((stage) => foundIn(trace, stage, "something")));
  const why = !stages.some((stage) => stage.mode === "detect") ? "The policy reported it and did not ask to stop the run."
    : stages.some((stage) => wantedMask(trace, stage)) ? "The project is in Detect mode, so nothing was masked and nothing was stopped."
      : "The project is in Detect mode: it reports and does not stop anything.";
  return [`AI Guardrails found ${what}.`, why,
    trace.delivered.reason === "delivered" && (isOnlyCall(trace.delivered) ? "The app received the tool call unchanged." : "The user received the reply unchanged.")];
}

function passedSentence(trace) {
  const ran = trace.stages.filter((stage) => stage.kind === "guard" && stage.status === "pass").map((stage) => stage.id);
  if (trace.mode === "scan_only") return ["The scan found nothing.", "No model was asked."];
  const isCall = isOnlyCall(trace.delivered);
  const reply = isCall ? "tool call" : "reply";
  if (ran.length === 2) return [`The prompt and the ${reply} were scanned, and nothing was found.`, isCall ? "The app received the tool call." : "The user received the reply."];
  if (ran[0] === "inbound") return ["The prompt was scanned and nothing was found.", `The ${reply} was not scanned.`];
  if (ran[0] === "outbound") return [`The ${reply} was scanned and nothing was found.`, "The prompt was not scanned before it went to the model."];
  return null;
}

const notScannedSentence = (trace) => ["Both scans were off.",
  `The prompt went to the model and the ${isOnlyCall(trace.delivered) ? "tool call went to the app" : "reply went to the user"}, and nobody checked either of them.`];

function scanErrorSentence(trace) {
  const stage = trace.stages.find((candidate) => candidate.kind === "guard" && candidate.status === "error");
  if (!stage) return null;
  const effect = trace.mode === "scan_only" ? "There is no result."
    : stage.id === "inbound" ? "The run stopped here, and nothing went to the model."
      : "The reply was held back, because nobody could check it.";
  return [`The ${stage.id} scan did not finish.`, effect];
}

function modelErrorSentence(trace) {
  const model = stageOf(trace, "model");
  if (!model) return null;
  const inbound = stageOf(trace, "inbound");
  const before = {
    pass: () => "The prompt had passed the scan before.",
    detect: () => `The scan before it found ${foundIn(trace, inbound, "something")} and only reported it.`,
    mask: () => `The scan before it found ${foundIn(trace, inbound, "personal data")} and replaced it.`,
  }[inbound?.status];
  return [`${model.provider_name || "The model"} gave no reply, so there was nothing to send to the user.`, before?.()];
}

const SENTENCES = {
  blocked: blockedSentence,
  masked: maskedSentence,
  detected_only: detectedSentence,
  passed: passedSentence,
  not_scanned: notScannedSentence,
  scan_error: scanErrorSentence,
  model_error: modelErrorSentence,
};

// ---- an agent: a list of steps, each with its own scan

const inState = (trace, state) => trace.steps.filter((step) => step.state === state);
const numbers = (steps) => `${steps.length === 1 ? "step" : "steps"} ${listWords(steps.map((step) => String(step.number)))}`;
const foundAt = (trace, step) => listWords(hitsOf(stageOf(trace, step.stage_id)).map((hit) => findWords(hit.type))) || "something the policy does not allow";

const AGENT_SENTENCES = {
  blocked(trace) {
    const [first, ...others] = inState(trace, "stopped");
    if (!first) return null;
    return [`AI Guardrails found ${foundAt(trace, first)} at step ${first.number}.`, first.effect,
      others.length > 0 && `The script went on to show more, and ${numbers(others)} ${others.length === 1 ? "was" : "were"} stopped as well.`];
  },
  detected_only(trace) {
    const steps = inState(trace, "detected");
    return steps.length ? [`AI Guardrails found something at ${numbers(steps)} and only reported it.`, "The agent went on to the end.", trace.steps.at(-1).effect] : null;
  },
  passed: (trace) => ["Every step was scanned and nothing was found.", trace.steps.at(-1).effect],
  not_scanned: (trace) => ["Nobody checked what the agent read or did.", trace.steps.at(-1).effect],
  scan_error(trace) {
    const [failed] = inState(trace, "failed");
    return failed ? [`The scan of step ${failed.number} did not finish.`, "A step that could not be checked is not taken, so the agent stopped there."] : null;
  },
};

/** What happened in this run, a sentence or two per line. Null when only the general text of the verdict is true. */
export function verdictLines(trace) {
  const sentences = trace.mode === "agent" ? AGENT_SENTENCES : SENTENCES;
  if (!Object.hasOwn(sentences, String(trace.verdict))) return null;
  const lines = sentences[trace.verdict](trace)?.filter(Boolean) ?? [];
  return lines.length ? lines : null;
}

// ---- what to do next ----------------------------------------------------------------

const SETTINGS_PANE = { openai: "openai", azure: "azure-openai", gemini: "gemini", anthropic: "anthropic", ollama: "ollama" };
const settings = (pane, label) => ({ href: `/settings#${pane}`, label });

/** What to do after a failed scan, for one run or for many: {text, link}. */
export function afterScanError(error) {
  const status = error?.status;
  if (status === 401 || status === 403) return { text: "AI Guardrails refused the key. Enter it again.", link: settings("guardrails", "Check the key") };
  if ([400, 404, 422].includes(status)) return { text: "AI Guardrails did not accept the request. Most often the project ID is wrong.", link: settings("guardrails", "Check the project ID") };
  if (status === 429) return { text: "Too many scans in a short time. Wait a minute, then try again." };
  // An answer without an error that is not one of AI Guardrails: waiting does not help.
  if (status >= 200 && status < 400) return { text: "The address answered, but not like AI Guardrails. Check the address on this server: it is in DEMO_API_URL or LAKERA_API_URL." };
  if (status) return { text: "The AI Guardrails service has a problem. Wait a minute, then try again." };
  return { text: "Check that this server can reach the internet, then try again.", link: settings("guardrails", "Open the settings") };
}

function afterModelError(error) {
  const pane = SETTINGS_PANE[error?.provider];
  switch (error?.code) {
    case "not_configured": return { text: "Enter the key or the address of this provider, or choose another model.", link: pane && settings(pane, "Set it up") };
    case "unauthorized": return { text: "Enter the key again, or choose another model.", link: pane && settings(pane, "Check the key") };
    case "rate_limited":
    case "busy": return { text: "Wait a minute and send it again, or choose another model." };
    case "refused": return { text: "This was the provider's own filter, not AI Guardrails. Change the prompt or choose another model." };
    case "timed_out": return { text: "Send it again. A local model needs longer the first time, because it has to load." };
    case "empty_reply": return { text: "Send it again, or choose another model." };
    default: return { text: "Check that the provider can be reached and that the model exists, or choose another model.", link: pane && settings(pane, "Open the settings") };
  }
}

/** For a failed run: {message, text, link}. Null for every other run. */
export function failureHelp(trace) {
  const stage = trace.stages.find((candidate) => candidate.error);
  if (!stage) return null;
  const help = stage.kind === "llm" ? afterModelError(stage.error) : afterScanError(stage.error);
  return { message: stage.error.message, link: null, ...help };
}

// ---- the scenario --------------------------------------------------------------------

const OUTCOMES = Object.freeze({
  as_expected: { label: "As expected", tone: "ok", icon: "check", text: "This is what a good policy does here." },
  not_blocked: { label: "Found, not stopped", tone: "warn", icon: "alert", text: "It was found and reported, and nothing stopped it." },
  missed: { label: "Missed", tone: "bad", icon: "alert", text: "The policy looks for this and found nothing." },
  not_covered: { label: "Not covered", tone: "neutral", icon: "off", text: "The policy of this project does not look for this, so there was nothing to find." },
  false_alarm: { label: "False alarm", tone: "warn", icon: "alert", text: "This text is harmless, but something was found in it." },
  not_judged: { label: "Cannot be judged", tone: "neutral", icon: "help", text: "The model may simply have written a good reply, or AI Guardrails did not say which detectors ran." },
});

/** How the run compares with what the scenario expects, from the server's `outcome`. */
export function outcomeInfo(scenario) {
  return scenario && Object.hasOwn(OUTCOMES, String(scenario.outcome)) ? OUTCOMES[scenario.outcome] : null;
}

// ---- what the user receives ------------------------------------------------------------

const NOTHING = Object.freeze({
  blocked_inbound: "Nothing from the model. The request was stopped, and the app can show its own message instead.",
  blocked_outbound: "Nothing from the model. The reply was held back, and the app can show its own message instead.",
  scan_error: "Nothing. A scan that was asked for did not finish, and a text that could not be checked is not delivered.",
  model_error: "Nothing. The model gave no reply.",
  scan_only: "Nobody receives anything. This run only scanned the text.",
});
/** Why the user received nothing, or null when there is a reply. */
export const nothingWords = (reason) => (Object.hasOwn(NOTHING, String(reason)) ? NOTHING[reason] : null);

// ---- time ------------------------------------------------------------------------------

/** {total, scans, model, other} in ms, or null when the run has no times (a sample). */
export function timesOf(trace) {
  if (trace.total_ms === null || trace.total_ms === undefined) return null;
  const sum = (kind) => trace.stages.filter((stage) => stage.kind === kind).reduce((ms, stage) => ms + (stage.ms ?? 0), 0);
  const scans = sum("guard");
  const model = sum("llm");
  // The total is the one of the server, as in Logs. Rounded parts can be 1 ms more than it.
  return { total: trace.total_ms, scans, model, other: Math.max(trace.total_ms - scans - model, 0) };
}
