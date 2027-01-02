// The parts of Gateway Mode that need no browser: following a job, lost connections, the wording.

import assert from "node:assert/strict";
import { afterEach, test } from "node:test";

import { GatewayError, get, post } from "../../static/js/pages/gateway/api.js";
import { followJob, jobInTheWay } from "../../static/js/pages/gateway/jobs.js";
import { errorText, logText, sessionFacts } from "../../static/js/pages/gateway/logwords.js";
import { approveLabel, planGroups, settingRows, stepSubject } from "../../static/js/pages/gateway/planwords.js";
import { openPage, currentStatus, refreshStatus } from "../../static/js/pages/gateway/state.js";
import { railSteps } from "../../static/js/pages/gateway/rail.js";
import * as words from "../../static/js/pages/gateway/words.js";

const realFetch = globalThis.fetch;
afterEach(() => { globalThis.fetch = realFetch; });

const caught = async (promise) => {
  try { await promise; } catch (error) { return error; }
  throw new Error("expected an error");
};
const lost = () => new GatewayError({ what: "lost" }, 0);

// ------------------------------------------------------------------ calls

test("a read that nobody answers is a lost connection", async () => {
  globalThis.fetch = async () => { throw new TypeError("Failed to fetch"); };
  const error = await caught(get("status"));
  assert.equal(error.isLost, true);
  assert.match(error.detail.what, /lost its connection/);
});

test("a change that nobody answers may have arrived", async () => {
  globalThis.fetch = async () => { throw new TypeError("Failed to fetch"); };
  const error = await caught(post("apply"));
  assert.equal(error.detail.what, "The console did not answer");
  assert.match(error.detail.why, /may have arrived/);
  assert.match(error.detail.state, /not known/);
});

test("the page of a proxy counts as no answer, an answer of the console does not", async () => {
  for (const status of [502, 503, 504]) {
    globalThis.fetch = async () => new Response("<html>Bad gateway</html>", { status });
    assert.equal((await caught(post("apply"))).isLost, true, String(status));
  }
  globalThis.fetch = async () => new Response(JSON.stringify({ error: { what: "Wrong key", state: "Nothing was changed." } }), { status: 502 });
  const error = await caught(post("connect"));
  assert.equal(error.isLost, false);
  assert.equal(error.detail.what, "Wrong key");
});

// ------------------------------------------------------------------ jobs

test("polling waits longer after each failure and goes on until the job ends", async () => {
  const answers = [lost(), lost(), lost(), lost(), lost(), { status: "running" }, lost(), { status: "done" }];
  const waits = [];
  const connection = [];
  const job = await followJob("j1", {
    read: async () => { const next = answers.shift(); if (next instanceof Error) throw next; return next; },
    wait: async (ms) => { waits.push(ms); },
    onConnection: (isConnected) => connection.push(isConnected),
  });
  assert.equal(job.status, "done");
  assert.deepEqual(waits, [1000, 2000, 5000, 10000, 10000, 1000, 1000]);
  assert.deepEqual(connection, [false, true, false, true]);
});

test("polling stops when the console no longer knows the job", async () => {
  const gone = new GatewayError({ what: "Unknown job", state: "It is not known how it ended." }, 404);
  const error = await caught(followJob("j1", { read: async () => { throw gone; }, wait: async () => assert.fail("no second try") }));
  assert.equal(error, gone);
});

test("the running job is read from the refusal", () => {
  const job = { id: "j2" };
  assert.equal(jobInTheWay(new GatewayError({ what: "Busy", code: "web.job_running", details: { job } }, 409)), job);
  assert.equal(jobInTheWay(new GatewayError({ what: "No" }, 400)), null);
});

// ------------------------------------------------------------------ never more certain than the data

test("enforcement is confirmed only by the confirmed flag", () => {
  assert.equal(words.enforcementOutcome({ confirmed: true, verdict: "BLOCKED" }).tone, "ok");
  const open = words.enforcementOutcome({ confirmed: false, verdict: "BLOCKED", diagnosis: ["no gateway log"] });
  assert.equal(open.title, "Enforcement not confirmed");
  assert.doesNotMatch(JSON.stringify(open), /BLOCKED/);
  assert.deepEqual(open.reasons, ["No gateway log"]);
});

test("a blocked prompt without proof is not called blocked", () => {
  const names = { provider: "OpenAI", gateway: "HQ-GW" };
  assert.equal(words.resultVerdict({ verdict: "BLOCKED", proven: false }, names).title, "Connection ended");
  assert.equal(words.resultVerdict({ verdict: "BLOCKED", proven: true }, names).title, "Blocked");
});

test("a log that may belong to another prompt is not shown as proof", () => {
  assert.equal(words.logProof({ log_match: { note: "Another prompt is closer", delta_s: 2 } }, true).state, "other");
  assert.equal(words.logProof({ log_match: { timely: false, delta_s: 400 } }, true).state, "other");
  const match = words.logProof({ log_match: { action: "Prevent", delta_s: 3 } }, true);
  assert.equal(match.state, "match");
  assert.equal(match.text, "Written 3 seconds from the prompt.");
  assert.equal(words.logProof({}, false).title, "Gateway logs not checked");
});

test("a point that an apply still works on is not called saved or published", () => {
  assert.equal(words.rollbackState({ status: "recorded" }).label, "Being applied");
  assert.equal(words.rollbackState({ status: "publishing" }).label, "Being published");
});

test("a rollback that left something is partly done", () => {
  assert.equal(words.rollbackOutcome({ ok: true }).title, "Rolled back");
  assert.equal(words.rollbackOutcome({ ok: true, complete: false }).title, "Partly rolled back");
  assert.equal(words.rollbackOutcome({ ok: false }).tone, "bad");
  assert.equal(words.rollbackState({ status: "rollback-partial" }).label, "Partly rolled back");
  assert.equal(words.rollbackState({ status: "something-new" }).canRollBack, true);
});

test("published is not the same as installed", () => {
  assert.equal(words.applyOutcome({ published: true, installed: true }).title, "Published and installed");
  assert.match(words.applyOutcome({ published: true }, { steps: [{ kind: "install" }] }).text, /still enforces the policy it had before/);
  assert.match(words.applyOutcome({ published: true }, { steps: [] }).text, /You chose not to install/);
  assert.equal(words.applyOutcome({}).title, "Nothing had to be changed");
});

test("the verdict of preflight counts what blocks", () => {
  const check = (id, status, blocking = true) => ({ id, status, blocking });
  assert.equal(words.preflightVerdict({ ok: false, checks: [check("a", "fail"), check("b", "fail")] }).title, "2 things block the demo");
  const warned = words.preflightVerdict({ ok: true, checks: [check("a", "warn")] });
  assert.deepEqual([warned.tone, warned.title], ["warn", "Ready, with 1 warning"]);
  assert.match(words.preflightVerdict({ ok: true, checks: [check("a", "skip"), check("b", "pass")] }).text, /1 check could not be made/);
  assert.match(words.preflightVerdict({ ok: true, checks: [check("workforce_ai", "skip")] }).text, /has passed/);
  assert.equal(words.preflightVerdict({ ok: false, checks: [check("a", "pass")] }).title, "Not ready");
});

test("the policy is described with the options of the form", () => {
  const options = { profile_name: "P", rule_name: "R", scope: "client", install: false, package: "" };
  const text = words.policySummary(options, { address: "192.0.2.5", gatewayPackage: "Standard" });
  assert.match(text, /this server \(192\.0\.2\.5\) to the policy package Standard/);
  assert.match(text, /does not install the policy/);
});

test("a published plan whose installation has an unknown end is not called not installed", () => {
  const label = (install_status) => words.rollbackState({ status: "published", install_status }).label;
  assert.equal(label(null), "Published, not installed");
  assert.equal(label({ threat_prevention: "not installed" }), "Published, not installed");
  assert.equal(label({ threat_prevention: "unknown" }), "Not known if it was installed");
  assert.equal(label({ access: "not installed", threat_prevention: "installed" }), "Partly installed");
});

test("only what the server calls expected gets the green tick", () => {
  const names = { provider: "OpenAI", gateway: "HQ-GW" };
  const unread = { verdict: "ALLOWED", matched: true, assessment: "unproven", inspected: false, expect: "allow" };
  assert.equal(words.expectation(unread).text, "Not proven");
  assert.equal(words.expectation({ matched: true }).tone, "warn");
  assert.equal(words.resultVerdict(unread, names).tone, "warn");
  assert.match(words.resultVerdict(unread, names).text, /did not decrypt it/);
  const read = { ...unread, assessment: "expected", inspected: true };
  assert.equal(words.resultVerdict(read, names).text, "This prompt reached OpenAI.");
  assert.deepEqual(words.countResults([read, unread, { assessment: "unexpected" }]), { expected: 1, unproven: 1, unexpected: 1 });
  assert.equal(words.headlineResult([read, unread]), unread);
  assert.equal(words.resultVerdict({ verdict: "BLOCKED" }, names).title, "Connection ended");
  const stopped = (gateway) => words.resultVerdict({ verdict: "BLOCKED", proven: true }, { ...names, gateway }).text;
  assert.match(stopped(words.NO_GATEWAY), /^The gateway stopped/);
  assert.match(stopped("gw-1"), /^gw-1 stopped/);
});

test("midnight is 00, not 24", () => {
  const midnight = new Date(2026, 0, 2, 0, 5, 9);
  assert.match(words.clockTime(midnight.toISOString(), midnight), /^00.05.09$/);
});

test("times are written as on the other pages, with seconds to find them in a log", () => {
  const now = new Date(2026, 4, 5, 15, 0, 0);
  assert.equal(words.clockTime(new Date(2026, 4, 4, 9, 3, 7).toISOString(), now), "4 May 2026, 09:03:07");
  assert.equal(words.clockTime("", now), "");
  assert.equal(words.clockTime("no time", now), "no time");
});

test("a change that never answers ends as not known, not as a button that spins for ever", async () => {
  const limit = AbortSignal.timeout;
  AbortSignal.timeout = () => limit.call(AbortSignal, 5);
  globalThis.fetch = (_url, { signal }) => new Promise((_resolve, reject) => {
    const open = setTimeout(() => reject(new Error("no time limit")), 500);
    signal?.addEventListener("abort", () => { clearTimeout(open); reject(signal.reason); });
  });
  const started = performance.now();
  const error = await post("connect", {}).catch((thrown) => thrown);
  AbortSignal.timeout = limit;
  assert.ok(performance.now() - started < 400);
  assert.match(error.detail.state, /not known if anything was changed/);
});

// ------------------------------------------------------------------ the status

test("the newer of two answers is kept, in whatever order they arrive", async () => {
  openPage({ dataset: { api: "/gateway/api/" } });
  for (const order of [[0, 1], [1, 0]]) {
    const waiting = [];
    globalThis.fetch = () => new Promise((resolve) => waiting.push(resolve));
    const both = [refreshStatus(), refreshStatus()];
    for (const index of order) {
      waiting[index](new Response(JSON.stringify({ number: index })));
      await both[index];
    }
    assert.equal(currentStatus().number, 1, `order ${order}`);
  }
});

// ------------------------------------------------------------------ the line of steps

const CONNECTED = { connected: true, connection: { server: "192.0.2.10", port: 443 }, gateway: { name: "HQ-GW" }, web: {}, rollbacks: [], results: [] };

test("the steps after Connect say what is missing", () => {
  const steps = railSteps({ connected: false, web: {} });
  for (const id of ["preflight", "configure", "install"]) assert.deepEqual(steps[id], { state: "blocked", note: "Connect first" });
  assert.equal(railSteps({ ...CONNECTED, gateway: null }).install.note, "Choose a gateway first");
});

test("installed is only said when the server says it", () => {
  assert.equal(railSteps({ ...CONNECTED, demo_policy: { state: "installed" } }).install.note, "Installed on HQ-GW");
  assert.equal(railSteps({ ...CONNECTED, demo_policy: { state: "unknown" } }).install.state, "");
  const failed = { ...CONNECTED, demo_policy: { state: "not_installed" }, rollbacks: [{ id: "a", gateway: "HQ-GW", status: "published" }] };
  assert.deepEqual(railSteps(failed).install, { state: "attention", note: "Published, not installed" });
  const running = { ...CONNECTED, job: { kind: "rollback", status: "running", may_change: true } };
  assert.deepEqual(railSteps(running).install, { state: "running", note: "Rolling back" });
});

test("a rollback that stopped half way is not called no errors", () => {
  const status = { ...CONNECTED, rollbacks: [{ id: "1", gateway: "HQ-GW", status: "rolled-back" }, { id: "2", gateway: "HQ-GW", status: "rollback-partial" }] };
  assert.equal(words.halfRollback(status).id, "2");
  assert.deepEqual(railSteps(status).diagnostics, { state: "attention", note: "Partly rolled back" });
  assert.equal(words.halfRollback(CONNECTED), null);
});

test("a warning of the preflight is not called ready without a word", () => {
  const preflight = { ok: true, checks: [{ id: "a", status: "warn", blocking: false }] };
  assert.deepEqual(railSteps({ ...CONNECTED, preflight }).preflight, { state: "attention", note: "Ready, with 1 warning" });
});

test("a plan that no longer fits the form is not called done", () => {
  const status = { ...CONNECTED, plan: { template: "ai-agent-security", steps: [{}] } };
  assert.equal(railSteps(status).configure.note, "Plan with 1 step");
  assert.deepEqual(railSteps(status, true).configure, { state: "attention", note: "Plan is out of date" });
  assert.equal(railSteps(status, true).install.note, "Build the plan again first");
});

test("results without proof need attention", () => {
  assert.deepEqual(railSteps({ ...CONNECTED, results: [{ assessment: "unproven" }] }).demo, { state: "attention", note: "1 of 1 not proven" });
});

test("checks from before a change are not shown as ready", () => {
  const status = { ...CONNECTED, preflight: { ok: true, checks: [] } };
  assert.equal(railSteps(status).preflight.state, "done");
  assert.equal(railSteps({ ...status, web: { preflight_outdated: true } }).preflight.state, "");
});

// ------------------------------------------------------------------ a plan

test("a step names its object and its settings", () => {
  const step = { command: "add-threat-profile", display_payload: { name: "P", ips: true, "threat-emulation": false, "ai-agent-security-settings": { "project-id": "project-1" } } };
  assert.deepEqual(stepSubject(step), { type: "Threat profile", name: "P" });
  assert.deepEqual(settingRows(step.display_payload), [["IPS", "On"], ["Threat emulation", "Off"], ["Project ID", "project-1"]]);
  assert.equal(stepSubject({ command: "publish", display_payload: {} }), null);
});

test("a plan is grouped by where each step happens", () => {
  const plan = { server: "192.0.2.10", gateway: "GW", consent: { installs: true }, steps: [
    { kind: "add", action: "add" }, { kind: "add", action: "add" }, { kind: "publish", action: "publish" }, { kind: "install", action: "install" }, { kind: "script", action: "script" }] };
  assert.deepEqual(planGroups(plan).map((group) => [group.title, group.steps.length]), [
    ["Written on the management server 192.0.2.10", 2], ["Then make the changes active", 2], ["Run on the gateway GW", 1]]);
  assert.equal(approveLabel(plan), "Approve and install on GW");
  assert.match(approveLabel({ ...plan, consent: { installs: false } }), /do not install/);
});

test("a failed installation says if the changes were published", () => {
  const end = (install_status) => words.failedOutcome({ published: true, install_status });
  assert.match(end({ threat_prevention: "not installed" }).text, /The gateway does not have them/);
  assert.equal(end({ access: "not installed", threat_prevention: "installed" }).title, "Installed in part");
  for (const unknown of [{ threat_prevention: "unknown" }, { access: "installed", threat_prevention: "unknown" }, null]) {
    assert.equal(end(unknown).title, "It is not known if the policy was installed");
  }
  assert.doesNotMatch(words.failedOutcome({}).text, /published/);
  assert.equal(words.failedOutcome({ published: true, installed: true }).title, "Installed, then something failed");
});

test("prompts pass the gateway only when the checks have seen it", () => {
  assert.match(words.pathText({ checks: [{ id: "client_path", status: "pass" }] }, "GW"), /through GW/);
  assert.match(words.pathText({ checks: [{ id: "client_path", status: "warn" }] }, "GW"), /has not shown/);
  assert.match(words.pathText(null, "GW"), /has not shown/);
});

test("times of the management server are shown as local times", () => {
  assert.doesNotMatch(words.readableTimes("installed 2020-12-31T10:05+0000"), /T10:05|\+0000/);
  assert.equal(words.readableTimes(null), "");
});

// ------------------------------------------------------------------ text to copy

test("an error is copied with all its parts", () => {
  const text = errorText({ what: "It failed", why: "Because", server_said: "No", fix: ["One", "Two"], state: "Nothing was changed.", code: "x.y" });
  assert.equal(text, "It failed\nWhy: Because\nThe server said:\nNo\nWhat to do:\n1. One\n2. Two\nState: Nothing was changed.\nError code: x.y");
});

test("a log line is copied with its fields, without the empty ones", () => {
  assert.equal(logText({ ts: "T", level: "info", component: "mgmt", msg: "login ok", fields: { ms: 15, domain: null, targets: ["GW"] } }), 'T  INFO  mgmt  login ok  ms=15 targets=["GW"]');
});

test("the facts of a session without a connection claim nothing", () => {
  assert.deepEqual(sessionFacts({ connected: false }), [["Management server", "Not connected"]]);
});
