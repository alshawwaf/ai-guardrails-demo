// What the pages say about checks, plans, installations and results. Only functions from data to
// words, so that tests can read them. Rule: never more certain than the data.

import { formatMoment, formatWhen, plural } from "../../core/format.js";

const WAITING = "pending";

/** The engine writes reasons without a capital letter. */
export const sentence = (text) => String(text).replace(/^[a-z]/, (letter) => letter.toUpperCase());

/** What the page calls the gateway while none is chosen. */
export const NO_GATEWAY = "the gateway";
/** The gateway at the start of a sentence or as a label. The name of a real one stays as it is. */
export const atStart = (gateway) => (gateway === NO_GATEWAY ? sentence(gateway) : gateway);

export const isSystemData = (domain) => /^\s*system data\s*$/i.test(domain || "");

/** "14:03:20", with the date in front when it was not today. */
export function clockTime(value, now = new Date()) {
  const time = new Date(value || NaN);
  if (Number.isNaN(time.getTime())) return String(value || "");
  return time.toDateString() === now.toDateString() ? formatWhen(time, now) : formatMoment(time);
}

/** The engine writes times of the management server as 2026-12-31T10:05+0000. */
export const readableTimes = (text) => String(text || "").replace(/\d{4}-\d\d-\d\dT\d\d:\d\d(?::\d\d)?(?:Z|[+-]\d\d:?\d\d)/g, (time) => clockTime(time));

/** "Access Control installed, Threat Prevention not installed" */
export function installParts(status) {
  const names = { access: "Access Control", threat_prevention: "Threat Prevention" };
  return Object.entries(status || {}).map(([part, state]) => `${names[part] || part} ${state}`).join(", ");
}

// ------------------------------------------------------------------ preflight

export const findCheck = (report, id) => ((report && report.checks) || []).find((check) => check.id === id) || null;
const isBlocking = (check) => check.status === "fail" && Boolean(check.blocking);
const isWarning = (check) => check.id !== "workforce_ai" && (check.status === "warn" || (check.status === "fail" && !check.blocking));

export const blockingChecks = (report) => ((report && report.checks) || []).filter(isBlocking);
export const warningChecks = (report) => ((report && report.checks) || []).filter(isWarning);
export const quietChecks = (report) => ((report && report.checks) || []).filter((check) => !isBlocking(check) && !isWarning(check));

/** On top of Preflight when AI Guard changed something after the checks: they no longer say "Ready". */
export const OUTDATED_CHECKS = { tone: "neutral", icon: "info", title: "Check again", text: "These checks ran before the last change. Run them again to see what is there now." };

/** The one sentence on top of Preflight. */
export function preflightVerdict(report) {
  const blocking = blockingChecks(report).length;
  const warnings = warningChecks(report).length;
  const notMade = ((report && report.checks) || []).filter((check) => check.status === "skip" && check.id !== "workforce_ai").length;
  if (blocking) {
    return {
      tone: "bad", icon: "blocked", title: blocking === 1 ? "1 thing blocks the demo" : `${blocking} things block the demo`,
      text: blocking === 1 ? "Fix it, then check again." : "Fix them, then check again.",
    };
  }
  if (!report.ok) return { tone: "warn", icon: "help", failed: true, title: "Not ready", text: "The checks did not say why. Run them again." };
  if (warnings) return { tone: "warn", icon: "alert", title: `Ready, with ${plural(warnings, "warning")}`, text: "Nothing blocks the demo. Read below what can still go wrong." };
  if (notMade) return { tone: "ok", icon: "check", title: "Ready", text: `Nothing blocks the demo. ${plural(notMade, "check")} could not be made. See the list below.` };
  return { tone: "ok", icon: "check", title: "Ready", text: "Every check that the demo needs has passed." };
}

/** The way of the prompts. That they pass the gateway is only said when Preflight has seen it. */
export function pathText(report, gateway) {
  return (findCheck(report, "client_path") || {}).status === "pass"
    ? `Prompts go from this server through ${gateway} to the AI provider.`
    : `Prompts go from this server to the AI provider. Preflight has not shown that they pass ${gateway}.`;
}

// ------------------------------------------------------------------ rollback points

const POINT_STATES = {
  // The server shows these two only while the apply runs.
  recorded: { label: "Being applied", tone: "neutral", canRollBack: true },
  publishing: { label: "Being published", tone: "neutral", canRollBack: true },
  published: { label: "Published, not installed", tone: "warn", canRollBack: true },
  installed: { label: "Installed", tone: "ok", canRollBack: true },
  "publish-unknown": {
    label: "Not known if it was published", tone: "warn", canRollBack: true,
    text: "The connection ended while the changes were being published. Look in SmartConsole. If the changes are there, roll back.",
  },
  "rollback-published": {
    label: "Rolled back, policy not installed", tone: "warn", canRollBack: true,
    text: "The changes are undone on the management server. Roll back again to install the policy on the gateway.",
  },
  "rollback-partial": {
    label: "Partly rolled back", tone: "warn", canRollBack: true,
    text: "Something is left. Press the button to see what, and to finish it.",
  },
  "rollback-incomplete": {
    label: "Partly rolled back", tone: "warn", canRollBack: true,
    text: "A setting on the gateway is left. Press the button to see it, and to try again.",
  },
  "rolled-back": { label: "Rolled back", tone: "neutral", canRollBack: false },
  discarded: { label: "Nothing to undo", tone: "neutral", canRollBack: false },
};

const INSTALL_NOT_KNOWN = { label: "Not known if it was installed", tone: "warn", canRollBack: true, text: "The installation did not report how it ended. Look in SmartConsole > Tasks." };
const INSTALLED_IN_PART = { label: "Partly installed", tone: "warn", canRollBack: true, text: "The gateway has one part of the policy and not the other." };

/** How an installation that did not succeed ended: "none", "part" or "unknown". */
function installEnd(parts) {
  const states = Object.values(parts || {});
  if (states.length && states.every((state) => state === "not installed")) return "none";
  return states.includes("installed") && states.includes("not installed") ? "part" : "unknown";
}

/** What the page says about a rollback point of the status. */
export function rollbackState({ status, install_status: parts }) {
  if (status === "published" && parts) return { none: POINT_STATES.published, part: INSTALLED_IN_PART, unknown: INSTALL_NOT_KNOWN }[installEnd(parts)];
  return POINT_STATES[status] || { label: status ? `Unknown state (${status})` : "Unknown state", tone: "warn", canRollBack: true };
}

/** The newest rollback that stopped half way, or null. Its job did not fail, so there is no error to show. */
export const halfRollback = (status) =>
  (status.rollbacks || []).filter((point) => ["rollback-partial", "rollback-incomplete"].includes(point.status)).pop() ?? null;

/** How a finished rollback job is announced. */
export function rollbackOutcome(result) {
  const text = result.message || "";
  if (result.ok && result.complete !== false) return { tone: "ok", title: "Rolled back", text };
  if (result.ok) return { tone: "warn", title: "Partly rolled back", text };
  return { tone: "bad", title: "The rollback did not finish", text };
}

// ------------------------------------------------------------------ installation

const hasInstallStep = (plan) => ((plan && plan.steps) || []).some((step) => step.kind === "install");

/** How a finished apply job is announced. */
export function applyOutcome(result, plan) {
  if (result.installed) {
    return result.complete === false
      ? { tone: "warn", title: "Installed, and one thing is left for you", text: "Read what is left below." }
      : { tone: "ok", title: "Published and installed", text: `The gateway ${result.gateway || (plan && plan.gateway) || ""} has the new policy.`.replace(/\s+/g, " ") };
  }
  if (result.published) {
    return {
      tone: "warn", title: "Published, not installed",
      text: hasInstallStep(plan)
        ? "The gateway still enforces the policy it had before."
        : "You chose not to install. The gateway still enforces the policy it had before.",
    };
  }
  return { tone: "info", title: "Nothing had to be changed", text: result.message || "Everything in the plan was already in place." };
}

/** A failed apply job. What was done before it stopped decides what the title says. */
export function failedOutcome(result) {
  if (result.installed) return { tone: "warn", title: "Installed, then something failed", text: "The gateway has the new policy. Read what failed after that." };
  if (result.published) {
    return {
      none: { tone: "bad", title: "The installation stopped", text: "The changes are published on the management server. The gateway does not have them." },
      part: { tone: "bad", title: "Installed in part", text: "The changes are published on the management server. The gateway has one part of the policy and not the other." },
      unknown: { tone: "warn", title: "It is not known if the policy was installed", text: "The changes are published on the management server. Look in SmartConsole > Tasks to see what the gateway has." },
    }[installEnd(result.install_status)];
  }
  return { tone: "bad", title: "The installation stopped", text: "Read below what was changed before it stopped." };
}

/** What the test prompt after an installation showed. Only `confirmed` counts, not the verdict. */
export function enforcementOutcome(check) {
  if (!check) return null;
  if (check.confirmed) {
    return { tone: "ok", title: "Enforcement confirmed", text: "AI Guard sent one test attack after the installation, and the gateway stopped it.", reasons: [] };
  }
  return {
    tone: "warn", title: "Enforcement not confirmed",
    text: "AI Guard sent one test attack after the installation. Nothing proves that the gateway stopped it.",
    reasons: (check.diagnosis || []).map(sentence), error: check.error || null,
  };
}

// ------------------------------------------------------------------ results of prompts

/** The large result of one prompt. */
export function resultVerdict(result, { provider, gateway }) {
  if (result.verdict === "BLOCKED" && result.proven !== true) {
    return {
      id: "unproven", tone: "warn", icon: "help", failed: true, title: "Connection ended",
      text: `${provider} did not answer this prompt. Nothing proves yet that ${gateway} stopped it.`,
    };
  }
  if (result.verdict === "BLOCKED") {
    return { id: "blocked", tone: "bad", icon: "blocked", title: "Blocked", text: `${atStart(gateway)} stopped this prompt before it reached ${provider}.` };
  }
  if (result.verdict === "ALLOWED") {
    const isFine = result.assessment === "expected";
    const unread = { false: ` ${atStart(gateway)} did not decrypt it, so it could not check it.`, null: ` It is not known if ${gateway} could read it.` }[result.inspected ?? null] || "";
    return { id: "allowed", tone: isFine ? "ok" : "warn", icon: isFine ? "check" : "alert", title: "Allowed", text: `This prompt reached ${provider}.${unread}` };
  }
  if (result.verdict === "UNKNOWN") {
    return { id: "unknown", tone: "warn", icon: "help", failed: true, title: "Not clear", text: sentence(result.reason || "The answer does not show what happened to this prompt.") };
  }
  return { id: "error", tone: "warn", icon: "error", failed: true, title: "No result", text: sentence(result.reason || "The prompt could not be sent.") };
}

/** The server's assessment of a result as a pill. */
export function expectation(result) {
  if (result.assessment === "expected") return { text: "As expected", tone: "ok", icon: "check" };
  if (result.assessment === "unproven") return { text: "Not proven", tone: "warn", icon: "help" };
  return { text: result.expect === "allow" ? "Expected: goes through" : "Expected: blocked", tone: "warn", icon: "alert" };
}

/** How many results are expected, unexpected and unproven. */
export function countResults(results) {
  const count = (assessment) => results.filter((result) => result.assessment === assessment).length;
  const expected = count("expected");
  const unproven = count("unproven");
  return { expected, unproven, unexpected: results.length - expected - unproven };
}

const secondsApart = (seconds) => (seconds < 1 ? "less than a second" : plural(Math.round(seconds), "second"));

/**
 * What the gateway log says about a prompt.
 * @returns {{state: "none"|"other"|"match", title: string, text: string}} only "match" may be shown as proof
 */
export function logProof(result, isConnected) {
  const log = result.log_match;
  if (!log) {
    return isConnected
      ? { state: "none", title: "No gateway log found yet", text: "A log can take a minute to appear. Look again in a moment." }
      : { state: "none", title: "Gateway logs not checked", text: "Connect to the management server to look up the log." };
  }
  const apart = Math.abs(Number(log.delta_s));
  const distance = Number.isFinite(apart) ? `${secondsApart(apart)} ${log.before_prompt ? "before" : "from"} the prompt` : "";
  if (log.note || log.timely === false) {
    return { state: "other", title: "A log that may belong to another prompt", text: log.note || `It was written ${distance}.` };
  }
  return { state: "match", title: `Gateway log found: ${log.action || "no action given"}`, text: distance ? `Written ${distance}.` : "" };
}

/** Show this result first after a scene: what went wrong, else what is not proven, else a block, else the last one. */
export const headlineResult = (results) =>
  results.find((result) => !result.matched) || results.find((result) => result.assessment !== "expected") || results.find((result) => result.verdict === "BLOCKED") || results[results.length - 1] || null;

// ------------------------------------------------------------------ steps of a job

const STEP_STATES = {
  done: ["Done", "ok", "check"], pass: ["Passed", "ok", "check"], ok: ["Done", "ok", "check"],
  failed: ["Failed", "bad", "error"], fail: ["Failed", "bad", "error"], error: ["Failed", "bad", "error"],
  warning: ["Warning", "warn", "alert"], warn: ["Warning", "warn", "alert"], manual: ["You do this", "warn", "user"],
  running: ["Running", "info", null], skipped: ["Skipped", "neutral", "off"], skip: ["Skipped", "neutral", "off"],
  [WAITING]: ["Waiting", "neutral", null],
};

export function stepState(status) {
  const [label, tone, icon] = STEP_STATES[status] || STEP_STATES[WAITING];
  return { label, tone, icon };
}

// ------------------------------------------------------------------ changes of a plan

const CHANGE_LABELS = { add: "Add", update: "Change", set: "Change", delete: "Delete", publish: "Publish", install: "Install", script: "Run script", manual: "You do this", none: "No change" };

/** The kind of change as the user reads it: {id, label}. */
export function changeKind(step) {
  let id = step.action;
  if (step.kind === "script" && !["manual", "none"].includes(step.action)) id = "script";
  return { id, label: CHANGE_LABELS[id] || id };
}

const PLAN_NAMES = { "ai-agent-security": "Demo policy", "https-inspection": "HTTPS Inspection" };

/** What a plan or a rollback point is about, in two words. */
export const planName = (template) => PLAN_NAMES[template] || "Policy change";

/** Is a plan for the demo policy (and not the HTTPS Inspection fix)? */
export const isDemoPlan = (plan) => Boolean(plan) && plan.template === "ai-agent-security";

/** The policy a plan will make, in one sentence. `options` as POST plan takes them. */
export function policySummary(options, { address, gatewayPackage } = {}) {
  const scopes = { client: `this server${address ? ` (${address})` : ""}`, any: "everything behind the gateway" };
  const policy = options.package || gatewayPackage;
  const where = scopes[options.scope] || (options.scope ? `the object ${options.scope}` : "a network object that you still have to name");
  return `The plan adds the threat profile "${options.profile_name}" and the rule "${options.rule_name}" for the traffic of ${where}${policy ? ` to the policy package ${policy}` : ""}. ` +
    (options.install ? "It then installs the policy." : "It does not install the policy.");
}

/** What is known about the Guard API key. */
export function keyWords(key) {
  if (!key || !key.masked_key) return null;
  const who = { management: "The management server accepted it", lakera: "AI Guardrails accepted it" }[key.validated_by];
  return {
    tone: key.validated ? "ok" : "warn",
    title: key.validated ? `Key ${key.masked_key} works` : `Key ${key.masked_key} is not checked yet`,
    text: [key.validated && who, key.project_id && `project ${key.project_id}`].filter(Boolean).join(", "),
    message: key.message || "",
  };
}
