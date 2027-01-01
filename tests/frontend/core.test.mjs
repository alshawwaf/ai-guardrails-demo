import assert from "node:assert/strict";
import { afterEach, test } from "node:test";

import { api, ApiError, errorMessage, isAbort, isSignedOut, messageOf } from "../../static/js/core/api.js";
import { fileStamp, formatCount, formatMs, plural, shorten } from "../../static/js/core/format.js";
import { latestOnly, poll, sleep } from "../../static/js/core/poll.js";
import { readDefaultModel, readPref, writeDefaultModel, writePref } from "../../static/js/core/store.js";

const realFetch = globalThis.fetch;
afterEach(() => { globalThis.fetch = realFetch; });

function answer(status, body, seen = {}) {
  globalThis.fetch = async (url, options) => {
    Object.assign(seen, { url, options });
    return new Response(body, { status });
  };
  return seen;
}

test("api returns the data and leaves empty parameters out", async () => {
  const seen = answer(200, '{"logs":[1]}');
  assert.deepEqual(await api.get("/api/logs", { params: { page: 2, search: "", per_page: 20 } }), { logs: [1] });
  assert.equal(seen.url, "/api/logs?page=2&per_page=20");
  assert.equal(seen.options.credentials, "same-origin");
});

test("a question that is never answered ends, and a change has no limit", async () => {
  let signal;
  globalThis.fetch = (url, options) => new Promise((resolve, reject) => {
    signal = options.signal;
    signal?.addEventListener("abort", () => reject(signal.reason));
  });
  await assert.rejects(api.get("/x", { ms: 5 }), (error) => error.status === 0 && /did not answer/.test(error.message));
  api.post("/x");
  assert.equal(signal, undefined);
  const stop = new AbortController();
  const waiting = api.get("/x", { signal: stop.signal });
  stop.abort();
  await assert.rejects(waiting, isAbort);
});

test("a mistake in the page is not shown in the words of the browser", (t) => {
  const log = t.mock.method(console, "error", () => {});
  assert.equal(messageOf(new ApiError(500, "The logs could not be read")), "The logs could not be read");
  assert.equal(messageOf(new TypeError("x is undefined")), "A part of this page failed. Reload it.");
  assert.equal(log.mock.callCount(), 1);
});

test("the name of a file has the local time", () => {
  assert.equal(fileStamp(new Date(2026, 0, 2, 3, 4, 5)), "2026-01-02-03-04-05");
});

test("api sends changes as JSON, also without a body", async () => {
  const seen = answer(200, "{}");
  await api.delete("/api/logs");
  assert.equal(seen.options.headers["Content-Type"], "application/json");
  assert.equal(seen.options.body, "{}");
});

test("api throws the server's words with the status", async () => {
  answer(400, '{"error":"Prompt is required"}');
  await assert.rejects(api.post("/api/analyze", {}), (error) => {
    assert.ok(error instanceof ApiError);
    assert.equal(error.status, 400);
    assert.equal(error.message, "Prompt is required");
    return true;
  });
});

test("an HTML error page becomes a readable message", async () => {
  answer(502, "<html><h1>Bad Gateway</h1></html>");
  await assert.rejects(api.get("/api/logs"), (error) => error.status === 502 && !error.message.includes("<"));
  answer(200, "<html>sign in</html>");
  await assert.rejects(api.get("/api/logs"), /cannot read/);
});

test("ok:false with status 200 is an error", async () => {
  answer(200, '{"ok":false,"error":{"what":"The gateway refused the login."}}');
  await assert.rejects(api.get("/x"), /refused the login/);
});

test("an empty answer is null", async () => {
  globalThis.fetch = async () => new Response(null, { status: 204 });
  assert.equal(await api.delete("/api/logs/1"), null);
});

test("no connection is status 0, an abort stays an abort", async () => {
  globalThis.fetch = async () => { throw new TypeError("fetch failed"); };
  await assert.rejects(api.get("/x"), (error) => error.status === 0);
  globalThis.fetch = async () => { throw new DOMException("x", "AbortError"); };
  await assert.rejects(api.get("/x"), isAbort);
});

test("a 401 goes to the sign-in page once", async () => {
  const visited = [];
  globalThis.window = { location: { pathname: "/logs", search: "?verdict=blocked", hash: "#x", assign: (url) => visited.push(url) } };
  answer(401, "{}");
  await assert.rejects(api.get("/x"), isSignedOut);
  await assert.rejects(api.get("/y"), isSignedOut);
  assert.deepEqual(visited, ["/login?ended=1&next=%2Flogs%3Fverdict%3Dblocked%23x"]);
  delete globalThis.window;
});

test("errorMessage has words for an unknown status", () => {
  assert.match(errorMessage(418, null), /418/);
  assert.equal(errorMessage(500, { message: "Disk full" }), "Disk full");
});

const fakeStorage = (data = {}) => ({
  data,
  getItem: (key) => data[key] ?? null,
  setItem: (key, value) => { data[key] = value; },
  removeItem: (key) => { delete data[key]; },
});

test("default models are kept per provider", () => {
  const box = fakeStorage();
  writeDefaultModel("openai", "gpt-4o", box);
  writeDefaultModel("ollama", "llama3", box);
  assert.deepEqual(readDefaultModel(null, box), { provider: "ollama", model: "llama3" });
  assert.equal(readDefaultModel("openai", box).model, "gpt-4o");
  assert.equal(readDefaultModel("gemini", box).model, null);
});

test("the old single default model is taken over", () => {
  const box = fakeStorage({ default_provider: "openai", default_model: "gpt-4o" });
  assert.deepEqual(readDefaultModel(null, box), { provider: "openai", model: "gpt-4o" });
  assert.equal(readDefaultModel("ollama", box).model, null);
  writeDefaultModel("ollama", "llama3", box);
  assert.equal(readDefaultModel("openai", box).model, "gpt-4o");
  assert.equal(box.data.default_model, undefined);
});

test("blocked storage does not break the page", () => {
  const broken = { getItem() { throw new Error("denied"); }, setItem() { throw new Error("full"); }, removeItem() { throw new Error("denied"); } };
  assert.equal(readPref("theme", broken), null);
  assert.equal(writePref("theme", "light", broken), false);
  assert.equal(writePref("theme", "light", null), false);
});

test("latestOnly drops the older answer", async () => {
  const waiting = [];
  const run = latestOnly((signal, name) => new Promise((resolve) => waiting.push(() => resolve(name))));
  const first = run("first");
  const second = run("second");
  waiting[1]();
  waiting[0]();
  assert.equal(await second, "second");
  assert.equal(await first, undefined);
});

test("poll waits while the tab is hidden and survives an error", async () => {
  const listeners = {};
  const doc = { hidden: true, addEventListener: (name, fn) => { listeners[name] = fn; }, removeEventListener: () => {} };
  const realError = console.error;
  console.error = () => {};
  let calls = 0;
  const stop = poll(async () => { calls += 1; throw new Error("server away"); }, 5, { doc });
  await sleep(30);
  assert.equal(calls, 0);
  doc.hidden = false;
  listeners.visibilitychange();
  await sleep(80);
  stop();
  const before = calls;
  assert.ok(before >= 2, `called ${before} times`);
  await sleep(30);
  assert.equal(calls, before);
  console.error = realError;
});

test("sleep stops when it is aborted", async () => {
  const control = new AbortController();
  const waiting = sleep(10000, control.signal);
  control.abort();
  await assert.rejects(waiting, isAbort);
  await assert.rejects(sleep(10000, control.signal), isAbort);
});

test("numbers as text", () => {
  assert.equal(formatMs(142.6), "143 ms");
  assert.equal(formatMs(999.7), "1.0 s");
  assert.equal(formatMs(12345), "12 s");
  assert.equal(formatMs(null), "–");
  assert.equal(formatCount(12345), "12,345");
  assert.equal(plural(1, "log"), "1 log");
  assert.equal(plural(0, "log"), "0 logs");
  assert.equal(shorten("abcdef", 4), "abc…");
  assert.equal(shorten(null, 4), "");
});
