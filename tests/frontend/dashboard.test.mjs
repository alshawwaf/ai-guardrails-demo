import assert from "node:assert/strict";
import { test } from "node:test";

import { VERDICT_IDS } from "../../static/js/domain/verdicts.js";
import { scenarioTitle } from "../../static/js/domain/runs.js";
import { sameNumbers } from "../../static/js/pages/dashboard.js";

test("a low part of a bar keeps its colour", () => {
  assert.deepEqual([1, 4, 6, 7, 100].map(gapAbove), [0, 0, 0, 2, 2]);
});

test("a run names its scenario, from Logs and from the Dashboard", () => {
  assert.equal(scenarioTitle({ request: { scenario: { title: "Email" } } }), "Email");
  assert.equal(scenarioTitle({ scenario: "Email" }), "Email");
  assert.equal(scenarioTitle({ request: { scenario: null }, scenario: null }), "");
});
import { countOf, gapAbove, presentSeries } from "../../static/js/pages/dashboard/activity.js";
import { logsUrl } from "../../static/js/pages/dashboard/links.js";
import { clock, describePeriod, periodParams, readPeriod, savedStart, startDemo, writePeriod } from "../../static/js/pages/dashboard/period.js";
import { RESULT_ORDER } from "../../static/js/pages/dashboard/results.js";
import { activityText, blockedPlaces, findingsText, headline, intervalLabel, intervalName, joined, nothingFound, reportPeriod, scanCost, share, slowEndText, sources } from "../../static/js/pages/dashboard/words.js";

const memory = (start = {}) => {
  const values = new Map(Object.entries(start));
  return { getItem: (key) => values.get(key) ?? null, setItem: (key, value) => values.set(key, value), removeItem: (key) => values.delete(key) };
};
const NOW = Date.parse("2026-03-02T12:00:00Z");
const hoursAgo = (hours) => new Date(NOW - hours * 3600000).toISOString().replace(".000", "");

// ---- the time

test("the address decides the time, then a demo of today, then the last 24 hours", () => {
  const from = memory({ dashboard_demo_start: hoursAgo(2) });
  assert.deepEqual(readPeriod("?range=7d", { now: NOW, from }), { range: "7d" });
  assert.deepEqual(readPeriod(`?since=${hoursAgo(5)}`, { now: NOW, from }), { since: hoursAgo(5) });
  assert.deepEqual(readPeriod("?range=constructor", { now: NOW, from }), { since: hoursAgo(2) });
  assert.deepEqual(readPeriod("?since=yesterday", { now: NOW, from: memory() }), { range: "24h" });
});

test("an old demo can be chosen but is not opened, and one the server refuses is forgotten", () => {
  const old = memory({ dashboard_demo_start: hoursAgo(30) });
  assert.deepEqual(readPeriod("", { now: NOW, from: old }), { range: "24h" });
  assert.equal(savedStart(NOW, old), hoursAgo(30));
  assert.equal(savedStart(NOW, memory({ dashboard_demo_start: hoursAgo(31 * 24) })), "");
  assert.deepEqual(readPeriod(`?since=${hoursAgo(31 * 24)}`, { now: NOW, from: memory() }), { range: "24h" });
});

test("starting a demo counts from now, also after a reload", () => {
  const to = memory();
  const period = startDemo(NOW, to);
  assert.deepEqual(period, { since: "2026-03-02T12:00:00Z" });
  assert.deepEqual(readPeriod(writePeriod(period), { now: NOW, from: memory() }), period);
  assert.deepEqual(readPeriod("", { now: NOW + 1000, from: to }), period);
});

test("the server gets the clock of the browser", () => {
  const now = { getTimezoneOffset: () => 300 };
  assert.deepEqual(periodParams({ range: "24h" }, now), { range: "24h", utc_offset: -300 });
  assert.equal(describePeriod({ range: "1h" }), "in the last hour");
  assert.equal(clock(new Date(2026, 2, 2, 9, 5, 7), new Date(2026, 2, 2, 12)), "09:05");
  assert.equal(clock(new Date(2026, 2, 1, 9, 5, 7), new Date(2026, 2, 2, 12)), "1 Mar, 09:05");
});

test("a number leads to the runs it counts, never to benchmark runs", () => {
  assert.equal(logsUrl({ range: "24h" }, { verdict: ["blocked"] }), "/logs?verdict=blocked&kind=playground,gateway&range=24h");
  assert.equal(logsUrl({ since: "2026-03-02T12:00:00Z" }), "/logs?kind=playground,gateway&since=2026-03-02T12%3A00%3A00Z");
});

// ---- the first card

const NONE = { ...Object.fromEntries(VERDICT_IDS.map((id) => [id, 0])), unknown: 0 };
const numbers = (verdicts, scannedAndFailed = 0) => {
  const all = { ...NONE, ...verdicts };
  const sum = (ids) => ids.reduce((total, id) => total + all[id], 0);
  return { verdicts: all, total_runs: sum(Object.keys(all)), threats_blocked: all.blocked, total_scans: scannedAndFailed + sum(["blocked", "masked", "detected_only", "passed"]), threats_detected: sum(["blocked", "masked", "detected_only"]) };
};

test("the first sentence says what was blocked, and of how many", () => {
  const some = headline(numbers({ blocked: 2, masked: 1, detected_only: 1, passed: 4, not_scanned: 3 }));
  assert.deepEqual([some.count, some.title, some.tone], [2, "runs blocked", "bad"]);
  assert.equal(some.text, "25% of 8 scanned runs. Sensitive data was masked in 1. In 1, a threat was only reported.");
  assert.equal(headline(numbers({ blocked: 1 })).title, "run blocked");
});

test("without a block it does not claim one, and without a scan it does not say that all is well", () => {
  const clean = headline(numbers({ passed: 5 }));
  assert.deepEqual([clean.count, clean.tone, clean.text], [0, "neutral", "All 5 scanned runs passed."]);
  const detect = headline(numbers({ detected_only: 2, passed: 1 }));
  assert.match(detect.text, /^None of 3 scanned runs\. In 2, a threat was only reported\.$/);
  const unscanned = headline(numbers({ not_scanned: 3 }));
  assert.deepEqual([unscanned.count, unscanned.title], [null, "Nothing was scanned"]);
  assert.equal(headline(numbers({ not_scanned: 3, model_error: 1 })).title, "No scan results");
  const down = headline(numbers({ scan_error: 2, not_scanned: 1 }));
  assert.equal(down.title, "No scan gave an answer");
  for (const words of [unscanned, down]) assert.doesNotMatch(words.text, /passed|safe/i);
});

test("a run that failed after its scan is scanned, and is never one that passed", () => {
  const some = headline(numbers({ passed: 1, model_error: 1 }, 1));
  assert.deepEqual([some.count, some.text], [0, "None of 2 scanned runs. 1 run got no answer from the model."]);
  assert.match(headline(numbers({ passed: 1, scan_error: 2 })).text, /2 runs were stopped because a scan failed\.$/);
});

test("an empty list of detectors does not claim more than is known", () => {
  assert.match(nothingFound(numbers({ passed: 2 })).text, /^Every scan in this time was clean/);
  assert.match(nothingFound(numbers({ passed: 2, scan_error: 1 })).text, /Some scans failed/);
  assert.equal(nothingFound(numbers({ blocked: 1 })).title, "No detector was named");
  assert.equal(nothingFound(numbers({ not_scanned: 1 })).title, "No scan results");
});

test("every result has its place in the bar", () => {
  assert.deepEqual([...RESULT_ORDER].sort(), [...VERDICT_IDS, "unknown"].sort());
});

test("places, sources and shares in words", () => {
  assert.deepEqual(blockedPlaces({ prompt: 0, reply: 2, agent: 0, gateway: 0, unknown: 0 }), ["2 stopped at the reply"]); // a model did not have to write it
  assert.deepEqual(blockedPlaces({ prompt: 3, reply: 0, agent: 0, gateway: 1, unknown: 2 }),
    ["3 stopped at the prompt, before the model saw it", "1 stopped by the gateway", "2 saved by an older version, which did not say where"]);
  assert.equal(sources({ playground: 1, gateway: 2, benchmark: 1 }),
    "1 Playground run and 2 Gateway Mode runs. 1 Benchmark run is not counted, because a benchmark only compares.");
  assert.equal(sources({ playground: 0, gateway: 0, benchmark: 0 }), "");
  assert.deepEqual([share(1, 300), share(299, 300), share(1, 3), share(0, 5), share(5, 5), share(0, 0)], ["<1%", ">99%", "33%", "0%", "100%", "–"]);
  assert.equal(joined(["a", "b", "c"]), "a, b and c");
});

// ---- over time

const point = (start, verdicts) => ({ start, verdicts, blocked: verdicts.blocked || 0, runs: Object.values(verdicts).reduce((a, b) => a + b, 0) });

test("an interval is named as the server sent it, in the time of the reader", () => {
  assert.equal(intervalLabel("2026-03-02T09:05:00+05:30", 300), "09:05");
  assert.equal(intervalLabel("2026-03-02T00:00:00-11:00", 86400), "2 Mar");
  assert.equal(intervalName("2026-03-02T09:05:00+05:30", 60), "09:05");
  assert.equal(intervalName("2026-03-02T09:55:00Z", 300), "09:55 to 10:00");
  assert.equal(intervalName("2026-03-02T23:00:00Z", 3600), "2 Mar, 23:00 to 00:00");
});

test("the last interval ends when the numbers were counted", () => {
  const start = "2026-03-02T15:40:00+02:00";
  assert.equal(intervalName(start, 300, "2026-03-02T13:42:30Z"), "15:40 to 15:42"); // the server can have another time zone
  assert.equal(intervalName(start, 300, "2026-03-02T14:10:00Z"), "15:40 to 15:45");
  assert.equal(intervalName(start, 300, "2026-03-02T13:40:20Z"), "15:40");
  const one = point(start, { passed: 3 });
  assert.equal(activityText([one], 300, "2026-03-02T13:42:30Z"), "All 3 runs from 15:40 to 15:42, none of them blocked.");
  assert.equal(activityText([one], 300, "2026-03-02T13:40:20Z"), "All 3 runs at 15:40, none of them blocked.");
  const hour = point("2026-03-02T15:00:00+02:00", { passed: 3 });
  assert.equal(activityText([hour], 3600, "2026-03-02T13:42:30Z"), "All 3 runs on 2 Mar from 15:00 to 15:42, none of them blocked.");
  assert.equal(activityText([hour], 3600, "2026-03-02T13:00:30Z"), "All 3 runs on 2 Mar at 15:00, none of them blocked.");
});

test("the sentence of the timeline", () => {
  const first = point("2026-03-02T09:00:00Z", { blocked: 1, passed: 1 });
  const second = point("2026-03-02T09:05:00Z", { passed: 5 });
  assert.equal(activityText([first, second], 300), "Most runs from 09:05 to 09:10: 5, none of them blocked.");
  assert.equal(activityText([first], 3600), "Both runs on 2 Mar from 09:00 to 10:00, 1 of them blocked.");
  assert.equal(activityText([point("2026-03-02T09:00:00Z", { passed: 1 })], 60), "One run at 09:00.");
  assert.equal(activityText([first, second], 86400), "Most runs on 2 Mar: 5, none of them blocked.");
  assert.equal(activityText([point("2026-03-02T09:00:00Z", {})], 60), "No runs in this time.");
});

test("no run is missing from the timeline, whatever its result", () => {
  const every = point("2026-03-02T09:00:00Z", Object.fromEntries([...VERDICT_IDS, "unknown"].map((id) => [id, 1])));
  const series = presentSeries([every]);
  assert.equal(series.reduce((sum, one) => sum + countOf(every, one), 0), every.runs);
  assert.deepEqual(presentSeries([point("", { unknown: 1 })]).map((one) => one.label), ["Unknown result"]); // not "Failed"
  assert.deepEqual(presentSeries([point("", { passed: 2 })]).map((one) => one.label), ["Passed"]);
});

// ---- detectors and times

test("what was found and what scanning costs", () => {
  assert.equal(findingsText([{ name: "prompt_attack", runs: 1 }]), "Most often: Prompt attack, in 1 run. A run can have several.");
  const step = (runs, median) => ({ runs, median_ms: median, p95_ms: median });
  assert.deepEqual(scanCost({ steps: { scans: step(3, 292), run: step(3, 1300) }, scan_share: 18.6 }),
    { value: "292 ms", text: "added by scanning to a typical run. A whole run took 1.3\u00a0s. Scanning was 19% of the waiting time." });
  assert.equal(scanCost({ steps: { scans: step(0, null), run: step(0, null) }, scan_share: null }), null);
  assert.equal(slowEndText(3), "Slowest run");
  assert.match(slowEndText(20), /95 of 100/);
});

test("the report says which time it is about", () => {
  const day = (hour, minute, date = 2) => new Date(2026, 2, date, hour, minute).toISOString();
  assert.equal(reportPeriod({ start: day(14, 3), end: day(14, 31) }), "2 Mar 2026, 14:03 to 14:31");
  assert.equal(reportPeriod({ start: day(14, 3), end: day(9, 0, 3) }), "2 Mar 2026, 14:03 to 3 Mar 2026, 09:00");
});

test("only a change of the numbers draws the page again", () => {
  const data = (end, runs) => ({ period: { start: "a", end, step_seconds: 60 }, recent_logs: [end], total_runs: runs });
  assert.equal(sameNumbers(data("x", 1), data("y", 1)), true);
  assert.equal(sameNumbers(data("x", 1), data("x", 2)), false);
});
