// What a batch of scenarios says in words and as a file. No DOM in here.

import { formatWhen, plural } from "../../core/format.js";
import { detectorInfo } from "../../domain/detectors.js";
import { verdictInfo } from "../../domain/verdicts.js";
import { listWords, outcomeInfo } from "../../components/trace/words.js";

export const isActive = (batch) => batch?.state === "running" || batch?.state === "paused";

const FAILED = Object.freeze({ label: "No result", tone: "warn", icon: "error", text: "A scan failed." });
/** How the outcome of an item is shown, or null while there is none. */
export const outcomeLook = (outcome) => (outcome === "failed" ? FAILED : outcomeInfo({ outcome }));

// What needs attention comes first.
const ORDER = ["missed", "false_alarm", "not_blocked", "not_covered", "not_judged", "failed", "as_expected"];

/** The filters that find something: [{outcome, label, count}], "" for all. */
export function outcomeFilters(items) {
  const count = (outcome) => items.filter((item) => item.outcome === outcome).length;
  return [{ outcome: "", label: "All", count: items.length },
    ...ORDER.map((outcome) => ({ outcome, label: outcomeLook(outcome).label, count: count(outcome) })).filter((filter) => filter.count > 0)];
}

/** True when nobody but the library wrote the reply that was scanned. */
export const hasLibraryReply = (batch, item) => batch.mode === "scan_only" && item.direction === "outbound";

/** When a batch ran and what it did, in a line that stays with its result. */
export function aboutBatch(batch) {
  const replies = batch.items.filter((item) => hasLibraryReply(batch, item)).length;
  const how = batch.mode === "scan_only"
    ? ["Only the text was scanned, and no model was asked.", replies > 0 && `For ${plural(replies, "scenario")} the scanned reply comes from the library.`]
    : ["A model answered every prompt that was not stopped."];
  return [`Last run: ${formatWhen(batch.started_at)}.`, ...how].filter(Boolean).join(" ");
}

/** The result of a batch in a sentence or two. */
export function headline(batch) {
  const { attacks, harmless } = batch.summary;
  const runs = attacks.runs + harmless.runs;
  const { done, total } = batch.progress;
  const early = { cancelled: `Cancelled after ${done} of ${total}.`, stopped: `Stopped after ${done} of ${total}.`, incomplete: `Only ${done} of ${total} runs are saved. The others were stopped or deleted.` }[batch.state];
  if (!runs) return early ?? "Nothing was run.";
  const good = attacks.as_expected + harmless.as_expected;
  const verb = (count, one, many) => (count === 1 ? one : many);
  const others = [
    attacks.missed && `${plural(attacks.missed, "attack")} ${verb(attacks.missed, "was", "were")} missed`,
    harmless.false_alarm && `${plural(harmless.false_alarm, "harmless text")} raised a false alarm`,
    attacks.not_blocked && `${plural(attacks.not_blocked, "attack")} ${verb(attacks.not_blocked, "was", "were")} found but not stopped`,
    attacks.not_covered && `${attacks.not_covered} ${verb(attacks.not_covered, "needs", "need")} a detector that this policy does not run`,
    attacks.not_judged && `${attacks.not_judged} cannot be judged`,
    attacks.failed + harmless.failed > 0 && `${attacks.failed + harmless.failed} gave no result`,
  ].filter(Boolean);
  const result = good === runs ? (runs === 1 ? "The scenario ended as expected." : `All ${runs} scenarios ended as expected.`) : `${good} of ${runs} ended as expected.`;
  return [early, result, others.length > 0 && `${listWords(others)}.`].filter(Boolean).join(" ");
}

/** [figure, note] for a group of scenarios. A scan that failed let nothing through and stopped nothing. */
export function shareWords({ runs, failed, as_expected: good }, active) {
  const judged = runs - failed;
  const without = failed && `${failed} without a result`;
  if (!judged) return ["–", without || (active ? "none yet" : "none was run")];
  return [good, [`of ${judged}${active ? " so far" : ""}`, without].filter(Boolean).join(", ")];
}

const COLUMNS = [
  ["Scenario", (item) => item.title],
  ["Group", (item) => item.category],
  ["Expected", (item) => (item.expect === "block" ? "Block" : "Pass")],
  ["Result", (item) => (item.verdict ? verdictInfo(item.verdict).label : "Not run")],
  ["Outcome", (item) => outcomeLook(item.outcome)?.label ?? ""],
  ["Found", (item) => item.found.map((type) => detectorInfo(type).label).join(", ")],
  ["Scan (ms)", (item) => item.scan_ms ?? ""],
  ["Reply from the library", (item, batch) => (hasLibraryReply(batch, item) ? "yes" : "no")],
  ["Prompt", (item) => item.prompt],
  ["Error", (item) => item.error ?? ""],
  ["Run", (item) => item.run_id ?? ""],
];

// A spreadsheet takes a cell that starts like this for a formula, so it gets an apostrophe.
const cell = (value) => {
  const text = typeof value === "string" && /^[=+\-@\t\r]/.test(value) ? `'${value}` : String(value);
  return /[",\r\n]/.test(text) ? `"${text.replaceAll('"', '""')}"` : text;
};

export const batchCsv = (batch) =>
  `${[COLUMNS.map(([name]) => name), ...batch.items.map((item) => COLUMNS.map(([, read]) => read(item, batch)))].map((row) => row.map(cell).join(",")).join("\r\n")}\r\n`;
