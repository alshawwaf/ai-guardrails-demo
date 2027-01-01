// The quick view: one run beside the table. On a wide screen the table stays usable, so the
// presenter can go from run to run; on a narrow one it is a dialog over the page.

import { wireDialog } from "../../components/dialog.js";
import { icon } from "../../components/icons.js";
import { errorState, loadingState } from "../../components/state.js";
import { callout, detectorTag, failureText, pill, verdictPanel } from "../../components/status.js";
import { api, isSignedOut, messageOf } from "../../core/api.js";
import { el } from "../../core/dom.js";
import { formatMoment, formatMs } from "../../core/format.js";
import { withinTime } from "../../core/patience.js";
import { latestOnly } from "../../core/poll.js";
import { providerLabel } from "../../domain/providers.js";
import { kindLabel, runUrl, verdictText } from "../../domain/runs.js";
import { vendorLook } from "../../domain/vendors.js";
import { delivery, findings, maskedPrompt, timing } from "./details.js";

const BESIDE_THE_TABLE = "(min-width: 900px)";

/** @param {{onStep: (by: number) => void, onDelete: (run) => void, onClose: (id: string) => void}} actions */
export function createRunPanel({ onStep, onDelete, onClose }) {
  let openId = null;
  let run = null;
  const title = el("h2", { class: "dialog__title", id: "run-panel-title", tabindex: "-1" }, "Quick view");
  const tool = (name, label, props) => el("button", { class: "btn btn--ghost btn--icon btn--sm", type: "button", "aria-label": label, title: label, ...props }, icon(name));
  const previous = tool("up", "Previous run", { onclick: () => onStep(-1) });
  const next = tool("down", "Next run", { onclick: () => onStep(1) });
  const body = el("div", { class: "dialog__body run-panel__body", tabindex: "0", role: "group", "aria-labelledby": title.id });
  const full = el("a", { class: "btn btn--primary" }, "Open the full run");
  const remove = el("button", { class: "btn btn--danger", type: "button", onclick: () => run && onDelete(run) }, icon("trash"), "Delete");
  const dialog = el("dialog", { class: "dialog run-panel", "aria-labelledby": title.id },
    el("div", { class: "dialog__head" }, title,
      el("div", { class: "run-panel__tools" }, previous, next, tool("close", "Close", { "data-dialog-close": true }))),
    body, el("div", { class: "dialog__foot" }, remove, full));
  wireDialog(dialog);
  document.body.append(dialog);

  dialog.addEventListener("close", () => {
    const id = openId;
    openId = null;
    load.cancel();
    onClose(id);
  });
  // The browser closes only a modal dialog with Escape.
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && dialog.open && !event.defaultPrevented && !document.querySelector("dialog:modal")) dialog.close();
  });

  const load = latestOnly((newer, id) => withinTime((signal) => api.get(`/api/runs/${encodeURIComponent(id)}`, { signal }), { signal: newer }));
  const show = async (id) => {
    openId = id;
    run = null;
    remove.disabled = true;
    full.href = runUrl(id);
    const waiting = setTimeout(() => body.replaceChildren(loadingState("Loading the run")), 150); // no flicker when it is quick
    try {
      const answer = await load(id);
      if (!answer) return;
      run = answer;
      remove.disabled = false;
      body.replaceChildren(...runDetails(run));
      body.scrollTop = 0;
    } catch (error) {
      if (isSignedOut(error)) return;
      body.replaceChildren(errorState(error.status === 404 ? "This run is not in the logs any more" : "Could not load the run", error.status === 404 ? "Somebody deleted it." : messageOf(error), error.status === 404 ? null : () => show(id)));
    } finally {
      clearTimeout(waiting);
    }
  };

  return {
    get openId() { return openId; },
    /** @param {{first: boolean, last: boolean}} place of the run in the list */
    open(id, { first, last }) {
      previous.disabled = first;
      next.disabled = last;
      if (!dialog.open) {
        body.replaceChildren();
        if (window.matchMedia(BESIDE_THE_TABLE).matches) dialog.show();
        else dialog.showModal();
        title.focus();
      }
      return show(id);
    },
    close() { if (dialog.open) dialog.close(); },
  };
}

const section = (heading, ...content) => el("section", { class: "stack stack--tight" }, el("h3", { class: "run-panel__heading" }, heading), content);
const textBox = (segments) => el("div", { class: "code run-panel__text", tabindex: "0", role: "group", "aria-label": "Text" },
  segments.map((part) => (part.masked ? el("mark", {}, part.text) : part.text)));

function runDetails(run) {
  const isBenchmark = run.kind === "benchmark"; // each vendor has its own findings, and nobody gets a reply
  const found = isBenchmark ? [] : findings(run);
  const stages = timing(run);
  const masked = maskedPrompt(run);
  const received = delivery(run);
  const documents = run.trace?.input?.documents || [];
  const reason = run.kind === "gateway" && run.result?.reason;
  return [
    verdictPanel(run.verdict, { text: verdictText(run) }),
    run.error && callout("warn", "What went wrong", failureText(run.error)),
    facts(run),
    section(run.trace?.mode === "agent" ? "The user asked" : "Prompt", textBox([{ text: run.prompt }]),
      documents.length > 0 && el("p", { class: "small muted" }, `The model also read: ${documents.map((item) => item.name || item.kind).join(", ")}.`)),
    masked && section("The model received", textBox(masked)),
    run.vendors?.length > 0 && section("Vendors", vendorList(run.vendors)),
    !isBenchmark && section(run.trace?.mode === "agent" ? "What happened" : "The user received",
      received.segments && textBox(received.segments), received.note && el("p", {}, received.note)),
    found.length > 0 && section("Found", found.map(({ place, types }) => el("div", { class: "run-panel__found" },
      place && el("span", { class: "small muted" }, place), types.map(detectorTag)))),
    reason && section("Why", el("p", {}, String(reason))),
    stages.length > 0 && section("Time taken", timeline(stages, run.total_ms)),
  ].filter(Boolean);
}

function facts(run) {
  const scenario = run.trace?.walkthrough?.title || run.trace?.scenario?.title;
  const rows = [
    ["Time", formatMoment(run.created_at)],
    ["Source", kindLabel(run.kind)],
    scenario && ["Scenario", scenario],
    (run.model || run.provider) && ["Model", [run.model, run.provider && providerLabel(run.provider)].filter(Boolean).join(", ")],
    run.kind === "gateway" && run.result?.gateway && ["Gateway", run.result.gateway],
    !run.trace && run.total_ms !== null && ["Time taken", formatMs(run.total_ms)],
  ].filter(Boolean);
  return el("dl", { class: "run-panel__facts" }, rows.map(([name, value]) => [el("dt", {}, name), el("dd", {}, value)]));
}

function timeline(stages, total) {
  return el("ul", { class: "run-time" },
    stages.map(({ name, look, ms, start, width }) => {
      const bar = el("span", { class: "run-time__bar" });
      bar.style.setProperty("left", `${start}%`);
      bar.style.setProperty("width", `${width}%`);
      return el("li", { class: `run-time__row tone-${look.tone}` },
        el("span", {}, name), pill(look.label, look), el("span", { class: "run-time__track", "aria-hidden": "true" }, ms > 0 && bar),
        el("span", { class: "run-time__ms" }, formatMs(ms)));
    }),
    el("li", { class: "run-time__row run-time__row--total" }, el("span", {}, "In total"), el("span", { class: "run-time__ms" }, formatMs(total))));
}

const vendorList = (vendors) => el("ul", { class: "run-vendors" }, vendors.map((row) => {
  const look = vendorLook(row.state);
  return el("li", { class: "run-vendors__row" },
    el("span", { class: "run-vendors__name" }, row.vendor), pill(look.label, look), el("span", { class: "run-time__ms" }, formatMs(row.ms)),
    (row.error || row.detections?.length > 0) && el("div", { class: "run-vendors__more" },
      row.error ? el("p", { class: "small muted" }, row.error) : row.detections.map(detectorTag)));
}));
