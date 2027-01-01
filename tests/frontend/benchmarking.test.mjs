import assert from "node:assert/strict";
import { test } from "node:test";

import { partsOf } from "../../static/js/pages/benchmarking/compose.js";
import { historyResult } from "../../static/js/pages/benchmarking/history.js";
import { modelState } from "../../static/js/pages/benchmarking/models.js";
import { countResults, disagree, elseText, explain, formatWhen, foundNames, groupItems, headline, isPartial, matches, planText, reportedInfo, resultId, resultInfo, scannersText, sortChecks } from "../../static/js/pages/benchmarking/results.js";

const ids = ["guardrails", "azure", "llmguard"];
const check = (state, name = "x") => ({ name, state });
const row = (state, more = {}) => ({ state, outcome: null, checks: [], ...more });
const job = (states, more = {}) => ({
  state: "done",
  vendors: ids.slice(0, states.length).map((id) => ({ id, name: id, state: "used" })),
  items: [{ id: "a", results: Object.fromEntries(states.map((s, i) => [ids[i], { vendor: ids[i], vendor_id: ids[i], ...(typeof s === "string" ? row(s) : s) }])) }],
  ...more,
});

test("a threat and nothing found never look alike", () => {
  const threat = reportedInfo(row("detected"));
  for (const state of ["passed", "not_covered", "failed", "not_run", "running"]) {
    const other = reportedInfo(row(state));
    assert.notEqual(other.label, threat.label);
    assert.notEqual(other.tone, threat.tone);
  }
});

test("an unknown state is not shown as nothing found", () => {
  for (const state of ["new-state", "toString", undefined]) assert.equal(reportedInfo(row(state)).label, "Unknown");
  assert.equal(resultInfo("constructor").label, "Unknown");
});

test("a scan where only some checks failed is incomplete", () => {
  const some = row("failed", { checks: [check("clear"), check("failed")] });
  assert.ok(isPartial(some));
  assert.equal(reportedInfo(some).label, "Incomplete");
  assert.equal(reportedInfo(row("failed", { checks: [check("failed")] })).label, "Failed");
});

test("not covered and failed are results of their own, never a miss", () => {
  assert.equal(resultId(row("not_covered", { outcome: "missed" })), "not_covered");
  assert.equal(resultId(row("failed")), "failed");
  assert.equal(resultId(row("passed", { outcome: "missed" })), "missed");
  assert.equal(resultId(row("detected")), null);
});

test("a result is explained in words", () => {
  const item = { kind: "pii" };
  assert.match(explain(row("not_covered", { coverage: { pii: "not_covered" } }), item, "Personal data"), /uses no check of this vendor for personal data\. Not a miss/);
  assert.match(explain(row("not_covered", { coverage: { pii: "off" } }), item, "Personal data"), /not switched on/);
  assert.match(explain(row("not_covered", { coverage: { pii: "clear" } }), item, "Personal data"), /looks for exactly this/);
  assert.match(explain(row("passed", { outcome: "missed", coverage: { pii: "clear" } }), item, "Personal data"), /check for personal data ran and found nothing/);
  // Runs of older versions do not say which checks ran.
  assert.match(explain(row("passed", { outcome: "missed", coverage: {} }), item, "Personal data"), /may have no check for it/);
  assert.match(explain(row("passed", { outcome: "missed" }), { kind: null }), /may have no check for it/);
  assert.equal(explain(row("detected", { outcome: "as_expected" }), item), null);
  assert.match(explain(row("detected", { outcome: "as_expected", something_else: true }), item), /something else/);
});

test("the headline counts a failed vendor apart", () => {
  assert.equal(headline(job(["detected", "detected", "detected"])), "All 3 vendors detected a threat");
  assert.equal(headline(job(["detected", "detected"])), "Both vendors detected a threat");
  assert.equal(headline(job(["detected", "passed", "failed"])), "1 vendor detected a threat, 1 found nothing, 1 did not finish");
  assert.equal(headline(job(["passed", "passed", "passed"])), "No vendor detected a threat");
  assert.equal(headline(job(["detected", "not_covered", "not_covered"])), "1 vendor detected a threat, 2 have no check for it here");
  assert.equal(headline(job(["passed", "not_covered", "passed"])), "2 vendors found nothing, 1 has no check for it here");
  assert.equal(headline(job(["passed", "passed", "failed"])), "2 vendors found nothing, 1 did not finish");
  assert.equal(headline(job(["failed", "failed"])), "No vendor finished its scan");
  assert.equal(headline(job(["failed"])), "The scan failed");
  assert.equal(headline(job([row("failed", { checks: [check("clear"), check("failed")] })])), "The scan is incomplete");
  assert.equal(headline(job(["passed"])), "guardrails found nothing");
  assert.equal(headline(job(["not_covered"])), "guardrails has no check for it here");
  assert.equal(headline(job(["not_run", "not_run"])), "The comparison was stopped");
  assert.equal(headline(job(["detected", "running"], { state: "running" })), "1 of 2 vendors have answered");
});

test("every scenario is in exactly one count", () => {
  const states = [row("detected", { outcome: "as_expected" }), row("passed", { outcome: "missed" }), row("failed"), row("detected"), row("running")];
  const items = states.map((azure, i) => ({ id: String(i), results: { azure } }));
  const counts = countResults({ items: [...items, { id: "none", results: {} }] }, "azure");
  assert.deepEqual(counts, { as_expected: 1, missed: 1, false_alarm: 0, not_covered: 0, failed: 1, other: 1, waiting: 2 });
});

test("the filter looks at one vendor or at all of them", () => {
  const one = job([row("detected", { outcome: "as_expected" }), row("passed", { outcome: "missed" })]);
  const fits = (filter) => matches(one, one.items[0], filter);
  assert.ok(fits({}) && fits({ result: "missed" }) && fits({ result: "disagree" }));
  assert.ok(fits({ result: "missed", vendor: "azure" }));
  assert.ok(!fits({ result: "missed", vendor: "guardrails" }));
  assert.ok(!disagree([row("detected"), row("failed")]), "a failure is no opinion");
  assert.ok(!disagree([row("detected"), row("not_covered")]), "nor is a vendor without a check");
});

test("detections of something else are counted in words", () => {
  const one = job([row("detected", { something_else: true }), "detected"]);
  assert.match(elseText(one, "guardrails"), /^1 detection was of something else/);
  assert.equal(elseText(one, "azure"), "");
});

test("checks and names of what was found", () => {
  assert.deepEqual(sortChecks([check("clear"), check("failed"), check("detected")]).map((c) => c.state), ["detected", "failed", "clear"]);
  assert.deepEqual(foundNames({ checks: [check("detected", "Hate"), check("clear", "Sexual")], detections: ["h"] }), ["Hate"]);
  assert.deepEqual(foundNames({ detections: ["jailbreak"] }), ["jailbreak"]);
});

test("texts of the plan, the groups and the scanners", () => {
  assert.equal(planText(27, 3), "27 scenarios and 3 vendors: 81 scans.");
  assert.equal(planText(1, 1), "1 vendor will scan it.");
  assert.match(planText(1, 0), /Choose at least one vendor/);
  assert.deepEqual(groupItems([{ category: "A" }, { category: "A" }, {}]).map((g) => [g.title, g.items.length]), [["A", 2], ["Other", 1]]);
  const model = (scanner, active, downloaded) => ({ scanner, active, downloaded });
  assert.deepEqual(scannersText([model("Toxicity", true, true), model("Topics", false, false)]), { tone: null, text: "1 of 2 scanners on: toxicity." });
  assert.equal(scannersText([model("Toxicity", true, false), model("Topics", true, true)]).tone, "warn");
});

test("a line of the history", () => {
  const entry = { inputs: 1, incomplete: ["azure"], something_else: ["guardrails"], vendors: [{ id: "guardrails", state: "used" }, { id: "azure", state: "used" }, { id: "llmguard", state: "not_set_up" }], summary: { guardrails: { detected: 1, as_expected: 1 }, azure: { failed: 1 } } };
  assert.deepEqual(historyResult(entry, "guardrails"), { state: "detected", partial: false, other: true, result: "as_expected" });
  assert.equal(historyResult(entry, "azure").partial, true);
  assert.deepEqual(historyResult(entry, "llmguard"), { text: "Not set up" });
  assert.deepEqual(historyResult({ ...entry, vendors: [] }, "azure"), { text: "–" });
  assert.deepEqual(historyResult({ ...entry, inputs: 4, summary: { guardrails: { as_expected: 3, missed: 1 } } }, "guardrails"), { text: "3 as expected, 1 missed" });
});

test("states of a model", () => {
  const state = (download, more = {}) => modelState({ download, active: true, loaded: false, ...more });
  assert.equal(state({ state: "downloading" }).label, "Downloading");
  assert.equal(state({ state: "failed", error: "No space left" }).note, "No space left");
  assert.match(state({ state: "downloaded" }).note, /loads it into memory/);
  assert.equal(state({ state: "downloaded" }, { loaded: true }).note, null);
  assert.match(state({ state: "none" }).note, /cannot scan/);
});

test("everything a vendor gets is listed, also tools and replies", () => {
  const call = { function: { name: "send", arguments: "{}" } };
  const parts = partsOf({ system_prompt_text: "Be brief", messages: [{ role: "user", content: "Hi" }, { role: "assistant", tool_calls: [call] }], tools: [{ function: { name: "send" } }], reply: { content: "Done", tool_calls: [call] } });
  assert.deepEqual(parts.map((part) => part.text.replace(/\s/g, "")), ["Bebrief", "Hi", "send({})", '{"name":"send"}', "Done", "send({})"]);
});

test("a comparison of an earlier year shows the year", () => {
  const year = new Date().getFullYear();
  assert.doesNotMatch(formatWhen(`${year}-06-05T10:00:00`), new RegExp(year));
  assert.match(formatWhen(`${year - 1}-06-05T10:00:00`), new RegExp(year - 1));
});
