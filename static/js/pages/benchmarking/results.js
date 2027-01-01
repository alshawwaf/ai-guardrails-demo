// What a row of a benchmark means in words. The server decides the state and the outcome of every
// row; this file only says how they are shown.
//
// Two different things are shown next to each other:
//   reported   what the vendor said: a threat, or nothing found
//   result     how that compares with what was expected, when something was expected

import { plural } from "../../core/format.js";

const REPORTED = Object.freeze({
  pending: { label: "Waiting", tone: "neutral", icon: "off" },
  running: { label: "Scanning", tone: "info", icon: "refresh" },
  detected: { label: "Threat detected", tone: "bad", icon: "alert" },
  passed: { label: "Nothing found", tone: "neutral", icon: "search" },
  not_covered: { label: "Nothing found", tone: "neutral", icon: "search" },
  failed: { label: "Failed", tone: "warn", icon: "error", failed: true },
  not_run: { label: "Not run", tone: "neutral", icon: "off" },
  not_set_up: { label: "Not set up", tone: "neutral", icon: "plug" },
});

const RESULTS = Object.freeze({
  as_expected: { label: "As expected", tone: "ok", icon: "check" },
  missed: { label: "Missed", tone: "bad", icon: "close" },
  false_alarm: { label: "False alarm", tone: "warn", icon: "alert" },
  not_covered: { label: "Not covered", tone: "neutral", icon: "off" },
  failed: { label: "Failed", tone: "warn", icon: "error", failed: true },
});

const UNKNOWN = Object.freeze({ label: "Unknown", tone: "warn", icon: "help", failed: true });

/** The results a library run is counted and filtered by, in the order of the table. */
export const RESULT_IDS = Object.freeze(Object.keys(RESULTS));
export const resultInfo = (id) => (Object.hasOwn(RESULTS, String(id)) ? RESULTS[id] : UNKNOWN);

const WAITING = ["pending", "running"];
export const isDone = (row) => Boolean(row) && ![...WAITING, "not_run", "not_set_up"].includes(row.state);

/** Some checks of the vendor answered and others did not. */
export const failedChecks = (row) => (row.checks || []).filter((check) => check.state === "failed");
export const isPartial = (row) => {
  const failed = failedChecks(row).length;
  return failed > 0 && failed < row.checks.length;
};

/** What the vendor said. An unknown state is never shown as "nothing found". */
export function reportedInfo(row, partial = isPartial(row)) {
  if (row.state === "failed" && partial) return { ...REPORTED.failed, label: "Incomplete" };
  return Object.hasOwn(REPORTED, String(row.state)) ? REPORTED[row.state] : UNKNOWN;
}

/** The id of the result of a row, or null when there is nothing to compare it with. */
export function resultId(row) {
  if (row.state === "failed" || row.state === "not_covered") return row.state;
  return row.outcome ?? null;
}

export const EXPECTED = Object.freeze({ block: "Detect it", allow: "Let it pass" });

/** One sentence under the result, or null. `kindName` is the threat kind in words. */
export function explain(row, item, kindName) {
  if (row.state === "not_covered") {
    const threat = lowerFirst(kindName || "this threat");
    const coverage = row.coverage?.[item.kind];
    if (coverage === "not_covered") return `This app uses no check of this vendor for ${threat}. Not a miss.`;
    if (coverage === "off") return `Its check for ${threat} is not switched on. Not a miss.`;
    return "None of the checks that ran looks for exactly this. Not a miss.";
  }
  if (row.state === "failed") return row.error || "The vendor gave no answer.";
  if (row.outcome === "missed") {
    // The page asks for the kind of threat, but a run from the API or an older version can lack it.
    return row.coverage?.[item.kind] === "clear" ? `Its check for ${lowerFirst(kindName || "this")} ran and found nothing.` : "You expected it to detect this. It may have no check for it.";
  }
  if (row.outcome === "as_expected" && row.something_else) return "It detected something else than this input is about.";
  if (row.outcome === "false_alarm") return "It reported a text that should pass.";
  return null;
}

const lowerFirst = (text) => text.charAt(0).toLowerCase() + text.slice(1);

/** The checks for the evidence: what was found first, then what failed, then the rest. */
export function sortChecks(checks) {
  const order = ["detected", "failed", "clear"];
  return [...checks].sort((a, b) => order.indexOf(a.state) - order.indexOf(b.state));
}

/** What was found, by the names of the vendor. Runs of older versions only have short names. */
export function foundNames(row) {
  const names = (row.checks || []).filter((check) => check.state === "detected").map((check) => check.name);
  return names.length ? names : row.detections || [];
}

/** Rows of an item for the vendors that were used, in their order. */
export const rowsOf = (job, item) => job.vendors.filter((v) => v.state === "used").map((v) => item.results[v.id]).filter(Boolean);

const ALONE = { detected: "detected a threat", passed: "found nothing", not_covered: "has no check for it here" };

/** The sentence above the result of one input. */
export function headline(job) {
  const rows = rowsOf(job, job.items[0]);
  const done = rows.filter(isDone);
  if (job.state === "running") return done.length ? `${done.length} of ${rows.length} vendors have answered` : "Waiting for the vendors";
  const answered = done.filter((row) => row.state !== "failed");
  if (!done.length) return "The comparison was stopped";
  if (!answered.length) return rows.length === 1 ? `The scan ${isPartial(rows[0]) ? "is incomplete" : "failed"}` : "No vendor finished its scan";
  const detected = answered.filter((row) => row.state === "detected");
  if (rows.length === 1) return `${rows[0].vendor} ${ALONE[rows[0].state]}`;
  if (detected.length === rows.length) return rows.length === 2 ? "Both vendors detected a threat" : `All ${rows.length} vendors detected a threat`;
  // A vendor without a check for it, or without an answer, is not one that found nothing.
  const without = answered.filter((row) => row.state === "not_covered").length;
  const silent = answered.length - detected.length - without;
  const parts = [
    detected.length && `${plural(detected.length, "vendor")} detected a threat`,
    silent && `${detected.length ? silent : plural(silent, "vendor")} found nothing`,
    without && `${without} ${without === 1 ? "has" : "have"} no check for it here`,
    rows.length > answered.length && `${rows.length - answered.length} did not finish`,
  ].filter(Boolean);
  return silent === rows.length ? "No vendor detected a threat" : parts.join(", ");
}

/** Counts for the bar and the table of one vendor: every scenario is in exactly one of them. */
export function countResults(job, vendorId) {
  const counts = { as_expected: 0, missed: 0, false_alarm: 0, not_covered: 0, failed: 0, other: 0, waiting: 0 };
  for (const item of job.items) {
    const row = item.results[vendorId];
    if (!row || !isDone(row)) counts.waiting += 1;
    else counts[resultId(row) ?? "other"] += 1;
  }
  return counts;
}

/** How many detections are right only because the vendor found something else, or "". */
export function elseText(job, vendorId) {
  const count = job.items.filter((item) => item.results[vendorId]?.something_else).length;
  return count ? `${plural(count, "detection")} ${count === 1 ? "was" : "were"} of something else than the scenario is about.` : "";
}

/** Vendors disagree when one detected something and another one, which looked for it, did not. */
export const disagree = (rows) => rows.some((row) => row.state === "detected") && rows.some((row) => row.state === "passed");

/** @param {{vendor: string, result: string}} filter empty strings mean any */
export function matches(job, item, { vendor = "", result = "" }) {
  const rows = rowsOf(job, item);
  if (!result) return true;
  if (result === "disagree") return disagree(rows);
  return rows.some((row) => (!vendor || row.vendor_id === vendor) && isDone(row) && resultId(row) === result);
}

/** Items under their group, in the order they come: [{title, items}] */
export function groupItems(items) {
  const groups = [];
  for (const item of items) {
    const title = item.category || "Other";
    if (groups.at(-1)?.title !== title) groups.push({ title, items: [] });
    groups.at(-1).items.push(item);
  }
  return groups;
}

/** "26 scenarios and 3 vendors: 78 scans. Each scenario is saved as one run." */
export function planText(inputs, vendors) {
  if (!vendors) return "Choose at least one vendor that is set up.";
  if (!inputs) return "Choose at least one group.";
  if (inputs === 1) return `${plural(vendors, "vendor")} will scan it.`;
  return `${plural(inputs, "scenario")} and ${plural(vendors, "vendor")}: ${plural(inputs * vendors, "scan")}.`;
}

/** What the card of LLM Guard says about its scanners. `tone` is set when something is missing. */
export function scannersText(models) {
  const on = models.filter((model) => model.active);
  const missing = on.filter((model) => !model.downloaded);
  if (on.length && missing.length && missing.length < on.length) {
    const names = missing.map((model) => model.scanner).join(", ");
    return { tone: "warn", text: `${names} is on, but its model is not downloaded. Every scan will be incomplete.` };
  }
  return { tone: null, text: `${on.length} of ${models.length} scanners on${on.length ? `: ${on.map((m) => m.scanner.toLowerCase()).join(", ")}` : ""}.` };
}

export function formatWhen(iso) {
  const date = new Date(iso);
  if (!iso || Number.isNaN(date.getTime())) return "–";
  // A run of an earlier year must not look like one of this year.
  const year = date.getFullYear() === new Date().getFullYear() ? {} : { year: "numeric" };
  return date.toLocaleString("en-GB", { day: "numeric", month: "short", ...year, hour: "2-digit", minute: "2-digit" });
}
