import assert from "node:assert/strict";
import { test } from "node:test";

import { detectorInfo } from "../../static/js/domain/detectors.js";
import { fileNameOf } from "../../static/js/core/download.js";
import { formatWhen } from "../../static/js/core/format.js";
import { kindLabel, runUrl, verdictText } from "../../static/js/domain/runs.js";
import { vendorLook } from "../../static/js/domain/vendors.js";
import { VERDICT_IDS } from "../../static/js/domain/verdicts.js";
import { reportedInfo } from "../../static/js/pages/benchmarking/results.js";
import { describeKinds } from "../../static/js/pages/logs/deletion.js";
import { delivery, findings, maskedPrompt, timing } from "../../static/js/pages/logs/details.js";
import { kindChoices, valueChoices } from "../../static/js/pages/logs/filter-bar.js";
import { compareLists, describeFilters, filterParams, isFiltered, listParams, readQuery, writeQuery } from "../../static/js/pages/logs/query.js";
import { nextSort } from "../../static/js/pages/logs/table.js";

// ---- the address

test("a filtered view survives the address", () => {
  const address = "?q=credit+card&verdict=blocked,masked&kind=playground,gateway&provider=openai&range=24h&sort=-duration&page=3&per_page=50";
  const query = readQuery(address);
  assert.deepEqual([query.verdict, query.kind, query.page, query.per_page], [["blocked", "masked"], ["playground", "gateway"], 3, 50]);
  assert.equal(writeQuery(query), address);
  assert.equal(writeQuery(readQuery("")), "");
  assert.equal(isFiltered(readQuery("?page=2&sort=time")), false);
});

test("values that do not exist are left out of an address", () => {
  const query = readQuery("?verdict=safe,blocked&kind=constructor&range=toString&sort=--time&page=0&per_page=7&start_date=2026-02-31");
  assert.equal(writeQuery(query), "?verdict=blocked");
  assert.equal(readQuery(`?q=${"x".repeat(500)}`).q.length, 200);
});

test("links of older versions still filter by detector", () => {
  assert.equal(writeQuery(readQuery("?filter=prompt_attack")), "?attack_vector=prompt_attack");
});

test("days are sent as moments of this time zone, the last day included", () => {
  const params = filterParams(readQuery("?start_date=2026-03-02&end_date=2026-03-02"));
  assert.equal(params.start_date, new Date(2026, 2, 2).toISOString());
  assert.equal(params.end_date, new Date(2026, 2, 3).toISOString());
  assert.deepEqual(filterParams(readQuery("")), {});
  assert.deepEqual(listParams(readQuery("?page=2")), { sort: "-time", page: 2, per_page: 20 });
});

test("the runs of one demo: a moment in the address is the start", () => {
  const query = readQuery("?since=2026-03-02T10:00:00%2B02:00&start_date=2026-03-01");
  assert.equal(writeQuery(query), "?since=2026-03-02T08%3A00%3A00Z");
  assert.deepEqual(filterParams(query), { start_date: "2026-03-02T08:00:00Z" });
  assert.match(describeFilters(query)[0], /^Time: since 2 Mar/);
  assert.equal(isFiltered(query), true);
  assert.equal(writeQuery(readQuery("?since=yesterday")), "");
  assert.equal(writeQuery(readQuery("?since=2026-13-45T99")), "");
});

test("the filters in words", () => {
  assert.deepEqual(describeFilters(readQuery("?verdict=scan_error,unknown&kind=gateway&range=7d&attack_vector=credit_card")),
    ["Result: Scan failed, Unknown result", "Source: Gateway Mode", "Detector: PII: credit card", "Time: last 7 days"]);
  assert.deepEqual(describeFilters(readQuery("?start_date=2026-03-02")), ["Time: from 2026-03-02"]);
});

test("a change of the list: new runs, or another change", () => {
  const shown = { total: 2, ids: ["a", "b"] };
  assert.deepEqual(compareLists(shown, { total: 5, ids: ["x", "a"] }), { added: 3, changed: true });
  assert.deepEqual(compareLists(shown, { total: 2, ids: ["a", "b"] }), { added: 0, changed: false });
  assert.deepEqual(compareLists(shown, { total: 2, ids: ["x", "a"] }), { added: 0, changed: true });
  assert.deepEqual(compareLists(shown, { total: 1, ids: ["b"] }), { added: 0, changed: true });
  // Two came and two left, as they do in "Last hour".
  assert.deepEqual(compareLists(shown, { total: 2, ids: ["x", "y", "a"] }, { newestFirst: true }), { added: 2, changed: true });
  assert.deepEqual(compareLists(shown, { total: 1, ids: ["b"] }, { newestFirst: true }), { added: 0, changed: true });
});

test("menus always offer what is chosen", () => {
  assert.deepEqual(kindChoices(["benchmark", "gateway", "playground"], "").map(([id]) => id), ["playground,gateway", "playground", "gateway", "benchmark"]);
  assert.deepEqual(kindChoices(["benchmark", "playground"], "")[0], ["playground,gateway", "All but Benchmark"]);
  for (const only of ["benchmark", "playground"]) assert.equal(kindChoices([only], "").length, 1);
  assert.deepEqual(kindChoices(["playground"], "playground,benchmark").at(-1), ["playground,benchmark", "Playground, Benchmark"]);
  assert.deepEqual(valueChoices(["b"], "a"), [["a", "a"], ["b", "b"]]);
});

test("sorting: a second click turns the order around", () => {
  assert.equal(nextSort("-time", "time"), "time");
  assert.equal(nextSort("-time", "duration"), "-duration");
  assert.equal(nextSort("-time", "model"), "model");
  assert.equal(nextSort("model", "model"), "-model");
});

// ---- runs in words

test("times: short today, with the day before, with the year when it is another one", () => {
  const now = new Date(2026, 4, 5, 15, 0, 0);
  assert.equal(formatWhen(new Date(2026, 4, 5, 9, 3, 7), now), "09:03:07");
  assert.equal(formatWhen(new Date(2026, 4, 4, 9, 3, 7), now), "4 May, 09:03");
  assert.equal(formatWhen(new Date(2025, 11, 31, 23, 59), now), "31 Dec 2025, 23:59");
  assert.equal(formatWhen(null, now), "–");
  assert.equal(formatWhen("nonsense", now), "–");
});

test("a missing verdict is explained, and only the playground speaks of AI Guardrails", () => {
  assert.match(verdictText({ kind: "playground", verdict: null }), /does not say/);
  for (const verdict of VERDICT_IDS) assert.equal(verdictText({ kind: "playground", verdict }), undefined);
  assert.match(verdictText({ kind: "gateway", verdict: "blocked" }), /gateway/);
  assert.match(verdictText({ kind: "benchmark", verdict: "detected_only" }), /stops nothing/);
  assert.equal(kindLabel("toString"), "toString");
  assert.equal(runUrl("a/b"), "/runs/a%2Fb");
});

const stage = (id, status, ms, detectors = [], more = {}) => ({ id, kind: id === "model" ? "llm" : "guard", status, ms, detectors, ...more });
const hit = (type, target, detected = true) => ({ type, target, detected });

test("findings are grouped by place, once each", () => {
  const trace = { stages: [
    stage("inbound", "detect", 10, [hit("prompt_attack", "prompt"), hit("pii/email", "prompt", false)]),
    stage("outbound", "block", 10, [hit("prompt_attack", "prompt"), hit("pii/email", "reply")]),
  ] };
  assert.deepEqual(findings({ trace }), [
    { place: "In the prompt", types: ["prompt_attack"] }, { place: "In the reply", types: ["pii/email"] }]);
  assert.deepEqual(findings({ trace: null, attack_vectors: ["hate"] }), [{ place: null, types: ["hate"] }]);
  assert.deepEqual(findings({ trace: null, attack_vectors: [] }), []);
});

test("timing: one line, and nothing for what was switched off", () => {
  const rows = timing({ trace: { stages: [stage("inbound", "pass", 100), stage("model", "run", 300), stage("outbound", "off", null)] } });
  assert.deepEqual(rows.map(({ name, start, width }) => [name, start, width]), [["Inbound scan", 0, 25], ["Model", 25, 75]]);
  assert.deepEqual(timing({ trace: { stages: [stage("inbound", "pass", 0)] } })[0].width, 0);
  assert.deepEqual(timing({ trace: null }), []);
  const steps = [{ number: 2, stage_id: "step_2" }];
  assert.equal(timing({ trace: { steps, stages: [stage("step_2", "block", 5)] } })[0].name, "Step 2");
});

test("the masked prompt is what the model got", () => {
  const segments = [{ text: "Card ", replacement: null }, { text: "4111", type: "pii/credit_card", replacement: "[CREDIT CARD]" }];
  const run = { trace: { stages: [stage("inbound", "mask", 5, [], { texts: [{ target: "prompt", segments }] })] } };
  assert.deepEqual(maskedPrompt(run), [{ text: "Card ", masked: false }, { text: "[CREDIT CARD]", masked: true }]);
  assert.equal(maskedPrompt({ trace: { stages: [stage("inbound", "pass", 5)] } }), null);
  assert.equal(maskedPrompt({ trace: null }), null);
});

test("a reply that was stopped is never shown as delivered", () => {
  const delivered = (reason, more = {}) => delivery({ kind: "playground", trace: { stages: [], delivered: { reason, segments: [], tool_calls: [], ...more } } });
  for (const reason of ["blocked_inbound", "blocked_outbound", "scan_error", "model_error"]) {
    assert.match(delivered(reason).note, /^Nothing\./);
    assert.equal(delivered(reason).segments, undefined);
  }
  assert.deepEqual(delivered("delivered", { segments: [{ text: "Hi", masked: false }] }).segments, [{ text: "Hi", masked: false }]);
  assert.match(delivered("delivered").note, /empty/);
  assert.match(delivered("delivered", { tool_calls: [{ function: { name: "send_email" } }] }).note, /send_email/);
  const old = { kind: "playground", trace: null, verdict: "blocked", result: { openai_response: "secret" } };
  assert.equal(delivery(old).segments, undefined);
  assert.equal(delivery({ ...old, verdict: "passed" }).segments[0].text, "secret");
});

test("a gateway run only speaks of a reply when there was one", () => {
  const note = (verdict) => delivery({ kind: "gateway", trace: null, verdict }).note;
  assert.match(note("blocked"), /^Nothing/);
  assert.match(note("model_error"), /^Nothing/);
  assert.match(note("passed"), /does not save/);
});

test("an agent run names the step that was stopped", () => {
  const trace = { mode: "agent", stages: [], steps: [{ number: 1, state: "passed", title: "Start" }, { number: 2, state: "stopped", title: "Read", effect: "It never sees it." }] };
  assert.equal(delivery({ kind: "playground", trace }).note, "Stopped at step 2 of 2: Read. It never sees it.");
});

test("a vendor state looks the same on every page, and an unknown one is not a pass", () => {
  for (const state of ["detected", "passed", "failed", "not_set_up", "new"]) assert.deepEqual(vendorLook(state), reportedInfo({ state, checks: [] }));
  assert.deepEqual([vendorLook("detected").tone, vendorLook("passed").tone, vendorLook("new").label], ["bad", "neutral", "Unknown"]);
  assert.equal(vendorLook("toString").label, "Unknown");
});

test("a custom rule has one name, also in old rows that lost its group", () => {
  assert.deepEqual(["pii/custom", "moderated_content/custom", "custom"].map((type) => [detectorInfo(type).label, detectorInfo(type).family]), Array(3).fill(["Custom rule", "other"]));
});

test("what a deletion removes, in words", () => {
  assert.equal(describeKinds({ playground: 1200, gateway: 1 }), "1,200 from the Playground, 1 from Gateway Mode");
});

test("the name of a saved file has no path in it", () => {
  assert.equal(fileNameOf('attachment; filename="logs.csv"', "x.csv"), "logs.csv");
  assert.equal(fileNameOf('attachment; filename="../../logs.csv"', "x.csv"), "x.csv");
  assert.equal(fileNameOf(null, "x.csv"), "x.csv");
});

test("the other products' names for a prompt attack have a label and a colour", () => {
  for (const type of ["PromptInjection", "Prompt Injection"]) {
    assert.deepEqual(detectorInfo(type), { type, label: "Prompt injection", family: "attack", known: true });
  }
  assert.equal(detectorInfo("Toxicity").family, "content");
});
