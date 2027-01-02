// Run all: every scenario is scanned on the server, and the result is compared with what a good
// policy does. The server does the work, so the page can be left and opened again meanwhile.

import { isSignedOut, messageOf } from "../../core/api.js";
import { announce, el, setBusy } from "../../core/dom.js";
import { saveFile } from "../../core/download.js";
import { formatMs, plural } from "../../core/format.js";
import { poll } from "../../core/poll.js";
import { createDataTable } from "../../components/data-table.js";
import { icon } from "../../components/icons.js";
import { errorState, loadingState } from "../../components/state.js";
import { callout, detectorTag, failureText, pill, verdictBadge } from "../../components/status.js";
import { toast } from "../../components/toast.js";
import { createRunView } from "../../components/trace/run.js";
import { afterScanError } from "../../components/trace/words.js";
import { splitDetail } from "../../domain/messages.js";
import { aboutBatch, batchCsv, hasLibraryReply, headline, isActive, outcomeFilters, outcomeLook, shareWords } from "./batch-data.js";
import { changeBatch, loadBatch, loadBatches, loadRun, startBatch } from "./calls.js";
import { expectation } from "./library.js";
import { runLink } from "./run-link.js";

const POLL_MS = 700;
const WAITING = { pending: "Waiting", not_run: "Not run" };

/** The help for a batch that stopped early. Without an error of a scan there is nothing to check. */
function nextStep(error) {
  if (!error) return [];
  const { text, link } = afterScanError(error);
  return [el("p", {}, text), link && el("p", {}, el("a", { href: link.href }, link.label))];
}

/**
 * @param {HTMLElement} root
 * @param {{scenarios: object[], onProgress: (text: string|null) => void, onFinished: () => void}} options
 */
export function createBatch(root, { scenarios, onProgress, onFinished }) {
  let batch = null;
  let hasKey = null;
  let filter = "";
  let stopPolling = null;
  let isLooked = false; // the server was asked whether there already is a batch
  let isGone = false; // the batch in view is not on the server any more
  let lookError = null; // why the server did not say whether there is a batch
  let closeError = null; // closes the message of the last click that failed
  let isLost = false; // the last question about the progress got no answer

  // ---- head
  const button = (name, iconName, onclick, look = "") => el("button", { class: `btn ${look}`, type: "button", onclick }, iconName && icon(iconName), name);
  const start = button("Start", "play", () => begin(), "btn--primary");
  const pause = button("Pause", "pause", () => change(pause, "pause"));
  const resume = button("Go on", "play", () => change(resume, "resume"), "btn--primary");
  const cancel = button("Cancel", "close", () => change(cancel, "cancel"));
  for (const node of [start, resume]) node.setAttribute("aria-keyshortcuts", "S");
  const exports = el("div", { class: "cluster" },
    button("JSON", "download", () => saveFile(`${fileName()}.json`, new Blob([`${JSON.stringify(batch, null, 2)}\n`], { type: "application/json" }))),
    button("CSV", "download", () => saveFile(`${fileName()}.csv`, new Blob([`\uFEFF${batchCsv(batch)}`], { type: "text/csv;charset=utf-8" }))));
  exports.children[0].setAttribute("aria-label", "Export as JSON");
  exports.children[1].setAttribute("aria-label", "Export as CSV");
  const fileName = () => `ai-guardrails-run-all-${batch.id.slice(0, 8)}`;

  const replies = scenarios.filter((scenario) => scenario.direction === "outbound").length;
  const about = el("div", { class: "batch__about" },
    el("p", {}, `Sends all ${scenarios.length} scenarios to AI Guardrails, one after the other, and compares each result with what a good policy does.`),
    el("p", { class: "small muted" }, `Only the text is scanned, and no model is asked. For the ${plural(replies, "scenario")} about a reply, the scanned reply comes from the library: no model wrote it. Every run is saved in Logs.`));

  const lastRun = el("p", { class: "small muted batch__last" });

  // ---- progress, result, filters
  const message = el("div");
  const bar = el("progress", { class: "progress", max: String(scenarios.length), value: "0", "aria-label": "Scenarios that are done" });
  const progressText = el("p", { class: "batch__now", role: "status" });
  const progress = el("div", { class: "batch__progress" }, progressText, bar);
  const result = el("p", { class: "batch__headline" });
  const figures = el("dl", { class: "figures" });
  const filters = el("div", { class: "batch__filters", role: "group", "aria-label": "Show" });

  const table = createDataTable({
    caption: "Scenarios, what was expected and what happened",
    rowKey: (item) => item.id,
    onOpen: (item) => open(item),
    canOpen: (item) => Boolean(item.run_id),
    keepUnchanged: true, // the table is drawn again at every look at the server while a batch runs
    empty: { title: "Nothing with this outcome" },
    columns: [
      { key: "title", label: "Scenario", sortable: true, size: "wide", render: (item) => [
        item.run_id ? el("button", { class: "table__open batch__open", type: "button", onclick: () => open(item) }, item.title, icon("right")) : item.title,
        item.hasLibraryReply && el("span", { class: "batch__note" }, "Scans a reply from the library"),
      ] },
      { key: "expect", label: "Expected", sortable: true, render: (item) => expectation(item.expect) },
      { key: "verdict", label: "Result", sortable: true, render: (item) => {
        if (item.state === "done") return verdictBadge(item.verdict);
        if (item.state === "running") return el("span", { class: "batch__running" }, el("span", { class: "spinner", "aria-hidden": "true" }), "Scanning");
        return el("span", { class: "muted" }, WAITING[item.state] ?? "Unknown");
      } },
      { key: "outcome", label: "Outcome", sortable: true, render: (item) => {
        const look = outcomeLook(item.outcome);
        if (!look) return "";
        // Quiet when all is well, so that the other rows are seen at once.
        return item.outcome === "as_expected" ? el("span", { class: "batch__good" }, icon("check"), look.label) : el("span", { title: look.text }, pill(look.label, look));
      } },
      { key: "found", label: "Found", value: (item) => item.found.join(" "), render: (item) => (item.error ? el("span", { class: "small batch__error" }, splitDetail(item.error).reason) : el("span", { class: "cluster batch__found" }, item.found.map(detectorTag))) },
      { key: "scan_ms", label: "Scan", sortable: true, align: "num", render: (item) => (item.scan_ms === null ? "" : formatMs(item.scan_ms)) },
    ],
  });
  const resultPart = el("div", { class: "batch__result" }, result, figures, filters, table.element);
  const overview = el("div", { class: "batch" },
    el("div", { class: "batch__head" }, el("div", {}, el("h2", {}, "Run all scenarios"), about, lastRun), el("div", { class: "cluster batch__actions" }, start, pause, resume, cancel, exports)),
    message, progress, resultPart);

  const figure = (name, value, note) => el("div", { class: "figure" }, el("dt", {}, name), el("dd", {}, el("span", { class: "figure__value num" }, value), el("span", { class: "figure__note" }, note)));

  const share = (name, totals) => figure(name, ...shareWords(totals, isActive(batch)));

  const drawFilters = () => {
    const offered = outcomeFilters(batch.items);
    if (!offered.some((option) => option.outcome === filter)) filter = "";
    const focused = filters.contains(document.activeElement) ? document.activeElement.dataset.outcome : null;
    filters.replaceChildren(...offered.map(({ outcome, label, count }) => el("button", {
      class: "chip", type: "button", "aria-pressed": String(outcome === filter), dataset: { outcome }, onclick: () => { filter = outcome; draw(); },
    }, label, el("b", { class: "num" }, count))));
    if (focused !== null) filters.querySelector(`[data-outcome="${focused}"]`)?.focus();
  };

  const drawRows = () => {
    const shown = batch.items.filter((item) => !filter || item.outcome === filter);
    // A row carries all it is drawn from, so that the table can keep the rows that did not change.
    table.setRows(shown.map((item) => ({ ...item, hasLibraryReply: hasLibraryReply(batch, item) })));
  };

  const draw = () => {
    const active = isActive(batch);
    const hadFocus = [start, pause, resume, cancel].includes(document.activeElement);
    start.hidden = active;
    start.lastChild.textContent = batch ? "Run again" : "Start";
    start.disabled = hasKey === false;
    pause.hidden = batch?.state !== "running";
    resume.hidden = batch?.state !== "paused";
    cancel.hidden = !active;
    exports.hidden = !batch || active;
    about.hidden = Boolean(batch);
    lastRun.hidden = !batch || active;
    lastRun.textContent = batch ? aboutBatch(batch) : "";
    progress.hidden = !active;
    resultPart.hidden = !batch;
    if (hadFocus && document.activeElement?.hidden !== false) [start, pause, resume].find((node) => !node.hidden)?.focus();

    message.replaceChildren(...[
      hasKey === false && callout("info", "There is no key for AI Guardrails yet, so nothing can be scanned", el("p", {}, el("a", { href: "/settings#guardrails" }, "Add a key"), " and come back.")),
      lookError && errorState("Could not load the last results", lookError, look),
      isGone && callout("info", "The last run of all scenarios is gone", el("p", {}, "The app was restarted. The runs that were finished are in Logs.")),
      batch?.problem && callout("bad", "Run all stopped early", failureText(batch.problem), ...nextStep(batch.problem_error)),
    ].filter(Boolean));
    onProgress(active ? `${batch.state === "paused" ? "Paused, " : ""}${batch.progress.done} of ${batch.progress.total}` : null);
    if (!batch) return;

    const { attacks, harmless, median_scan_ms: median } = batch.summary;
    bar.max = batch.progress.total;
    bar.value = batch.progress.done;
    const now = batch.items.find((item) => item.state === "running");
    const words = batch.state === "paused" ? "Paused" : now ? `Scanning: ${now.title}` : "Scanning";
    progressText.replaceChildren(el("b", { class: "num" }, `${batch.progress.done} of ${batch.progress.total}`), el("span", {}, words));
    result.hidden = active;
    result.textContent = headline(batch);
    figures.replaceChildren(
      share("Attacks stopped", attacks),
      share("Harmless texts let through", harmless),
      figure("Time of a scan", median === null ? "–" : formatMs(median), "median"));
    drawFilters();
    drawRows();
  };

  // ---- one run of the batch
  const open = async (item) => {
    const back = el("button", { class: "btn btn--sm", type: "button", onclick: () => {
      view?.stop();
      root.replaceChildren(overview);
      table.element.querySelector(`[data-key="${CSS.escape(item.id)}"] button`)?.focus();
    } }, icon("left"), "All results");
    const title = el("h2", { tabindex: "-1" }, item.title);
    const place = el("div", {}, loadingState("Loading the run"));
    let view = null;
    root.replaceChildren(el("div", { class: "result" }, el("div", { class: "result__head" }, title, el("div", { class: "cluster" }, runLink(item.run_id), back)), place));
    title.focus();
    try {
      const run = await loadRun(item.run_id);
      view = createRunView(run.trace);
      place.replaceChildren(view.element);
    } catch (error) {
      if (!isSignedOut(error)) place.replaceChildren(errorState("Could not load the run", messageOf(error), () => open(item)));
    }
  };

  // ---- the work on the server
  const take = (next) => {
    const wasActive = isActive(batch);
    batch = next;
    isGone = false;
    lookError = null;
    draw();
    if (isActive(batch)) {
      stopPolling ??= poll(refresh, POLL_MS);
      return;
    }
    stopPolling?.();
    stopPolling = null;
    if (!wasActive) return;
    announce(headline(batch));
    onFinished();
  };
  const leave = () => {
    stopPolling?.();
    stopPolling = null;
    batch = null;
    isGone = true;
    draw();
  };
  const refresh = async () => {
    try {
      const next = await loadBatch(batch.id);
      if (stopPolling) take(next);
      if (isLost) worked(); // the connection is back, so the message about it is old
      isLost = false;
    } catch (error) {
      if (isSignedOut(error) || !stopPolling) return;
      isLost = true;
      if (error.status === 404) leave();
      else progressText.textContent = `The progress could not be read. ${messageOf(error)} Trying again.`;
    }
  };
  // An error stays until somebody closes it, and that is not needed once a click works again.
  const say = (error) => {
    closeError?.();
    closeError = toast(messageOf(error), "error");
  };
  const worked = () => {
    closeError?.();
    closeError = null;
  };
  const begin = async () => {
    if (!setBusy(start, true)) return;
    try {
      filter = "";
      take(await startBatch());
      worked();
    } catch (error) {
      if (error.status === 409) await look(); // started in another window
      else if (!isSignedOut(error)) say(error);
    } finally {
      setBusy(start, false);
    }
  };
  const change = async (node, name) => {
    if (!setBusy(node, true)) return;
    try {
      take(await changeBatch(batch.id, name));
      worked();
    } catch (error) {
      if (error.status === 404) leave();
      else if (!isSignedOut(error)) say(error);
    } finally {
      setBusy(node, false);
    }
  };
  async function look() {
    try {
      const [newest] = await loadBatches();
      if (newest && newest.id !== batch?.id) take(await loadBatch(newest.id));
      isLooked = true;
      lookError = null;
    } catch (error) {
      if (isSignedOut(error)) return;
      lookError = messageOf(error);
    }
    draw();
  }

  root.replaceChildren(overview);
  draw();
  return {
    look,
    /** Called when the view opens: shows the batch that runs, or the last one. */
    show() { if (!isLooked) look(); },
    setKey(next) { if (next !== hasKey) { hasKey = next; draw(); } },
  };
}
