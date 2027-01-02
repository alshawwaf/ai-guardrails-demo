// Step 6: the last error with its fix, the policy on the gateway, the log and the report.

import { emptyState } from "../../components/state.js";
import { toast } from "../../components/toast.js";
import { copyButton } from "../../components/trace/copy.js";
import { callout } from "../../components/status.js";
import { el, setBusy } from "../../core/dom.js";
import { fileStamp, plural } from "../../core/format.js";
import { saveFile } from "../../core/download.js";
import { latestOnly, poll } from "../../core/poll.js";
import { get } from "./api.js";
import { errorBlock, factList, showError } from "./blocks.js";
import { installCheck } from "./checks.js";
import { errorText, logFields, logText, sessionFacts } from "./logwords.js";
import { currentStatus, hook, onStatus, pageUrl, refreshStatus } from "./state.js";
import { clockTime, findCheck, halfRollback, rollbackState } from "./words.js";

const FOLLOW_MS = 2000;
const PARTS = {
  mgmt: "Management API", lakera: "AI Guardrails", probe: "Demo traffic", engine: "Engine", preflight: "Preflight", plan: "Plan",
  approval: "Approval", correlate: "Search for logs", diagnose: "Diagnosis", session: "Session", web: "Web console", gateways: "Gateways",
  scene: "Scenes", report: "Report", tls: "TLS",
};

// ------------------------------------------------------------------ last error

const ERROR_PAGES = [
  [/connect|tls|login/i, "connect", "Go to Connect"], [/preflight/i, "preflight", "Go to Preflight"], [/lakera/i, "configure", "Go to Configure"],
  [/plan|approv|apply|install|publish|script|rollback/i, "install", "Go to Approve and install"], [/scene|probe/i, "demo", "Go to the demo"],
];

/** What to say when nothing failed: a rollback can still be half done, and the log can still have errors. */
function noLastError(status, logged) {
  const point = halfRollback(status);
  if (point) {
    const { label, text } = rollbackState(point);
    return callout("warn", label, el("p", {}, `${text} `, el("a", { href: pageUrl("install") }, "Go to the rollback points")));
  }
  if (logged) return callout("info", "No open error", el("p", {}, `The log of this session has ${plural(logged, "line")} marked as an error. Choose Errors below to read ${logged === 1 ? "it" : "them"}.`));
  return callout("ok", "No errors in this session");
}

/** `logged`: how many lines of the log are errors */
function drawLastError(status, logged) {
  const error = status.web.last_error || (status.job && status.job.status === "failed" ? status.job.error : null);
  if (!error) {
    hook("diag-error").replaceChildren(noLastError(status, logged));
    return;
  }
  const page = ERROR_PAGES.find(([pattern]) => pattern.test(`${error.code || ""} ${error.type || ""}`));
  hook("diag-error").replaceChildren(
    el("div", { class: "cluster cluster--between" },
      el("p", { class: "small muted" }, error.at ? `At ${clockTime(error.at)}` : "The time is not known"),
      el("div", { class: "cluster" }, copyButton("Copy this error", () => errorText(error)), page && el("a", { class: "btn btn--sm", href: pageUrl(page[1]) }, page[2]))),
    errorBlock(error));
}

function drawInstall(status) {
  const check = findCheck(status.preflight, "last_install");
  const link = el("a", { href: pageUrl(status.connected ? "preflight" : "connect") }, status.connected ? "Go to Preflight" : "Go to Connect");
  if (check && status.web.preflight_outdated) {
    hook("diag-install").replaceChildren(callout("info", "Not read again since the last change", el("p", {}, "AI Guard started a change after Preflight read the last policy installation. Run the checks again to see what is there now. ", link)));
    return;
  }
  hook("diag-install").replaceChildren(check
    ? installCheck(check)
    : callout("info", "Not checked in this session", el("p", {}, "Preflight reads the last policy installation of the gateway. ", link)));
}

// ------------------------------------------------------------------ log

/** The same line again has the same key. Its number is the one in the log file. */
const lineKey = (record) => `${record.line ?? ""} ${logText(record)}`;

function logLine(record) {
  const level = String(record.level || "").toUpperCase();
  const fields = logFields(record);
  const parts = [
    el("span", { class: "gw-log__time" }, record.ts ? clockTime(record.ts, new Date(record.ts)) : ""), el("span", { class: "gw-log__level" }, level),
    el("span", { class: "gw-log__part" }, PARTS[record.component] || record.component || ""),
    el("span", { class: "gw-log__text" }, el("span", {}, record.msg), fields.length > 0 && el("span", { class: "gw-log__fields" }, fields.map(([name, value]) => `${name}=${value}`).join("  "))),
  ];
  const data = { dataset: { level }, title: record.line ? `Line ${record.line}` : null };
  if (!fields.length) return el("div", { class: "gw-log__line", ...data }, parts);
  return el("details", { class: "gw-log__entry", ...data }, el("summary", { class: "gw-log__line" }, parts),
    el("dl", { class: "gw-log__details" }, fields.map(([name, value]) => [el("dt", {}, name), el("dd", {}, value)])));
}

function drawParts(select, components) {
  const chosen = select.value;
  select.replaceChildren(el("option", { value: "" }, "All parts"), ...(components || []).map((name) => el("option", { value: name }, PARTS[name] || name)));
  select.value = chosen;
}

const LEVEL_NAMES = { ERROR: "Errors", WARN: "Warnings", HINT: "Hints" };
function drawLevels(select, counts) {
  for (const option of select.options) {
    if (LEVEL_NAMES[option.value]) option.textContent = `${LEVEL_NAMES[option.value]} (${(counts || {})[option.value] || 0})`;
  }
}

// ------------------------------------------------------------------ report

async function saveReport(button) {
  if (!setBusy(button, true)) return;
  try {
    const { report } = await get("report");
    if (!report) {
      toast("There is no report yet. Connect and run the demo first.", "info");
      return;
    }
    saveFile(`ai-guard-report-${fileStamp()}.json`, new Blob([JSON.stringify(report, null, 2)], { type: "application/json" }));
  } catch (error) {
    toast(error.message, "error");
  } finally {
    setBusy(button, false);
  }
}

export function startDiagnostics() {
  const view = hook("log-view");
  const level = document.getElementById("gw-log-level");
  const part = document.getElementById("gw-log-component");
  const follow = document.getElementById("gw-log-follow");
  const report = document.getElementById("gw-report-save");
  const refresh = document.getElementById("gw-log-refresh");

  let records = [];
  let lines = new Map(); // the text of a record -> its line on the page
  let shown = null; // what was asked for in the list on the page
  let logged = 0;
  let problem = null; // stands above the lines that are still there

  const drawLog = (data, asked) => {
    const isSame = shown === JSON.stringify(asked);
    const atEnd = !isSame || view.scrollHeight - view.scrollTop - view.clientHeight < 8;
    const before = isSame ? lines : new Map();
    shown = JSON.stringify(asked);
    records = data.records || [];
    // A line that is already there stays the same element: it may be open, or have the focus.
    lines = new Map(records.map((record) => [lineKey(record), record]).map(([key, record]) => [key, before.get(key) ?? logLine(record)]));
    const wanted = lines.size ? [...lines.values()] : [emptyState("No lines", asked.level || asked.component ? "Nothing matches this choice." : "The log starts when you connect.")];
    const kept = new Set(wanted);
    for (const node of [...view.children]) if (!kept.has(node)) node.remove();
    wanted.forEach((node, index) => { if (view.children[index] !== node) view.insertBefore(node, view.children[index] ?? null); });
    if (atEnd) view.scrollTop = view.scrollHeight;
  };
  const read = latestOnly((signal, asked) => get("log", { n: 500, ...asked }, { signal }));
  const load = async () => {
    const asked = { level: level.value, component: part.value };
    try {
      const data = await read(asked);
      if (!data) return; // another choice was made meanwhile
      problem?.remove();
      problem = null;
      drawLog(data, asked);
      drawParts(part, data.components);
      drawLevels(level, data.counts);
      logged = (data.counts || {}).ERROR || 0;
      draw(currentStatus());
      hook("diag-log-path").textContent = data.log_path ? `${data.live ? "" : "Closed session: "}${data.log_path}` : "";
    } catch (error) {
      if (!problem) {
        problem = el("div");
        view.before(problem);
      }
      showError(problem, error);
    }
  };

  // Drawn again only when something changed, so that following the log does not close what is open.
  hook("log-copy").replaceWith(copyButton("Copy these lines", () => records.map(logText).join("\n"), { small: false }));
  hook("session-copy").replaceWith(copyButton("Copy", () => sessionFacts(currentStatus()).map(([name, value]) => `${name}: ${value}`).join("\n")));
  let drawn = "";
  function draw(status) {
    if (!status) return;
    const now = JSON.stringify([logged, status.web.last_error, halfRollback(status), status.job && status.job.error, findCheck(status.preflight, "last_install"), status.web.preflight_outdated, sessionFacts(status)]);
    if (now === drawn) return;
    drawn = now;
    drawLastError(status, logged);
    drawInstall(status);
    hook("diag-session").replaceChildren(factList(sessionFacts(status)));
  }
  onStatus(draw);
  const showLost = (error) => {
    drawn = "";
    showError(hook("diag-error"), error);
  };
  [level, part].forEach((select) => select.addEventListener("change", load));
  refresh.addEventListener("click", async () => {
    if (!setBusy(refresh, true)) return;
    await Promise.all([load(), refreshStatus().catch(showLost)]);
    setBusy(refresh, false);
  });
  report.addEventListener("click", () => saveReport(report));

  const isRunning = (status) => Boolean(status.job) && status.job.status === "running";
  let wasRunning = isRunning(currentStatus());
  poll(async () => {
    if (!follow.checked) return;
    try {
      const running = isRunning(await refreshStatus());
      if (running || wasRunning) await load(); // once more after the end
      wasRunning = running;
    } catch (error) {
      showLost(error);
    }
  }, FOLLOW_MS);
  load();
}
