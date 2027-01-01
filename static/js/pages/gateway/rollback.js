// Roll back what a plan changed: the list of rollback points, the question before, the progress
// and what is left afterwards.

import { openDialog } from "../../components/dialog.js";
import { callout, messagePanel, pill } from "../../components/status.js";
import { el, setBusy } from "../../core/dom.js";
import { plural } from "../../core/format.js";
import { errorBlock, factList, stepList, textList } from "./blocks.js";
import { followChange, rollBack } from "./change.js";
import { targetStrip } from "./planview.js";
import { createProgress } from "./progress.js";
import { currentStatus, pageUrl } from "./state.js";
import { clockTime, planName, rollbackOutcome, rollbackState } from "./words.js";

const findPoint = (id) => ((currentStatus() || {}).rollbacks || []).find((point) => point.id === id) || null;

function undoList(undo) {
  if (!undo || !undo.length) return el("p", { class: "muted" }, "Nothing is left to undo on the management server.");
  return el("ol", { class: "gw-undo" }, undo.map((step) =>
    el("li", {}, el("p", {}, step.describe || step.step), step.note && el("p", { class: "small muted" }, step.note))));
}

// ------------------------------------------------------------------ while it runs, and the end

function outcome(rollbackId, { job, error }) {
  if (!job) return [errorBlock(error)];
  const result = (job.result && job.result.rollback) || {};
  const left = findPoint(rollbackId);
  const parts = [];
  if (job.status === "failed") {
    parts.push(errorBlock(job.error));
  } else {
    const end = rollbackOutcome(result);
    parts.push(messagePanel({ ...end, icon: { ok: "check", warn: "alert" }[end.tone] || "error" }));
  }
  (result.warnings || []).forEach((warning) => parts.push(callout("warn", null, el("p", {}, warning))));
  const byHand = (job.steps || []).filter((step) => step.status === "manual");
  if (byHand.length) parts.push(callout("warn", "You do this by hand", textList(byHand.map((step) => step.title))));
  if (left && rollbackState(left).canRollBack && (left.undo || []).length) {
    parts.push(el("div", { class: "stack stack--tight" }, el("h3", {}, "Still to undo"), undoList(left.undo)));
  }
  parts.push(stepList(job.steps));
  return parts;
}

/** Follow a rollback that already runs on the server, and show how it ended. */
export async function resumeRollback(container, job) {
  const { rollback_id: rollbackId } = job.target;
  const progress = createProgress(`Rollback ${rollbackId}`);
  container.replaceChildren(progress.element);
  const end = await followChange(job.id, progress);
  container.replaceChildren(...outcome(rollbackId, end));
}

// ------------------------------------------------------------------ the question before

function questionBody(point, choice) {
  const state = rollbackState(point);
  const installs = Boolean(point.consent && point.consent.installs);
  const install = installs && el("input", { type: "checkbox", checked: true });
  const agree = el("input", { type: "checkbox" });
  const consentText = el("div", {});
  const consentLabel = el("span", {});

  const drawConsent = () => {
    const consent = install && !install.checked ? point.consent_without_install : point.consent;
    consentText.replaceChildren(textList(consent.text));
    consentLabel.textContent = consent.checkbox;
    choice.label(install && install.checked ? `Roll back and install on ${point.gateway}` : "Roll back, install nothing");
    agree.checked = false;
    choice.change({ install: Boolean(install && install.checked), agreed: false });
  };
  if (install) install.addEventListener("change", drawConsent);
  agree.addEventListener("change", () => choice.change({ install: Boolean(install && install.checked), agreed: agree.checked }));
  drawConsent();

  return el("div", { class: "stack" },
    targetStrip({ ...currentStatus().connection, ...point }),
    factList([["Undoes", planName(point.template)], ["Saved", clockTime(point.created_at)], ["State", state.label]]),
    state.text && callout("warn", null, el("p", {}, state.text)),
    el("div", { class: "stack stack--tight" }, el("h3", {}, "What is undone, in this order"), undoList(point.undo)),
    install && el("label", { class: "check" }, install, `Install the policy on ${point.gateway} afterwards`),
    el("div", { class: "stack stack--tight" }, el("h3", {}, "What you agree to"), consentText),
    el("label", { class: "check gw-consent" }, agree, consentLabel));
}

/** Show what a rollback undoes, ask, and run it. Works on every page. */
export function openRollback(rollbackId) {
  const point = findPoint(rollbackId);
  if (!point) {
    openDialog({
      title: `Roll back ${rollbackId}`, size: "sm",
      body: el("p", {}, "This page does not know this rollback point. Connect to the management server it belongs to, then open Approve and install."),
      actions: [el("a", { class: "btn btn--primary", href: pageUrl("connect") }, "Go to Connect")],
    });
    return;
  }

  if (point.blocked) {
    openDialog({ title: `Roll back ${rollbackId}`, size: "sm", body: el("p", {}, point.blocked), actions: [el("button", { class: "btn", type: "button", "data-dialog-close": true }, "Close")] });
    return;
  }

  let choice = { install: true, agreed: false };
  const errors = el("div", {});
  const close = el("button", { class: "btn", type: "button", "data-dialog-close": true }, "Cancel");
  const start = el("button", { class: "btn btn--danger-solid", type: "button", disabled: true });
  const body = questionBody(point, { change: (next) => { choice = next; start.disabled = !next.agreed; }, label: (text) => { start.textContent = text; } });
  const content = el("div", { class: "stack" }, body, errors);

  start.addEventListener("click", async () => {
    if (!choice.agreed || !setBusy(start, true)) return;
    errors.replaceChildren();
    const progress = createProgress(`Rollback ${point.id}`);
    const end = await rollBack(point.id, choice, progress, () => {
      start.remove();
      close.textContent = "Close";
      content.replaceChildren(progress.element);
    });
    if (end.started) {
      content.replaceChildren(...outcome(point.id, end));
    } else {
      errors.replaceChildren(errorBlock(end.error, { actions: false }));
      setBusy(start, false);
    }
  });
  openDialog({ title: `Roll back ${point.id} on ${point.gateway}`, body: content, actions: [close, start] });
}

// ------------------------------------------------------------------ the list

function pointItem(point, disabled) {
  const state = rollbackState(point);
  return el("li", { class: `gw-point tone-${state.tone}`, dataset: { rollback: point.id, status: point.status } },
    el("div", { class: "gw-point__head" },
      el("h3", {}, planName(point.template)), pill(state.label, { tone: state.tone }),
      el("p", { class: "small muted" }, el("span", { class: "mono" }, point.id), ` · ${[point.gateway, point.package, clockTime(point.created_at)].filter(Boolean).join(" · ")}`)),
    state.text && el("p", {}, state.text),
    state.canRollBack && point.blocked && el("p", { class: "gw-point__blocked" }, point.blocked),
    state.canRollBack && el("div", { class: "gw-point__undo" }, el("p", { class: "small muted" }, "A rollback would do this:"), undoList(point.undo)),
    state.canRollBack && !point.blocked && el("div", {}, el("button", { class: "btn btn--danger", type: "button", disabled, onclick: () => openRollback(point.id) }, `Roll back ${point.id}`)));
}

const pointList = (points, disabled) => el("ul", { class: "gw-points" }, points.map((point) => pointItem(point, disabled)));

/** The rollback points of this management server, the newest first. Finished ones are folded away. */
export function rollbackList(points, { disabled = false, hidden = 0 } = {}) {
  const newest = [...points].reverse();
  const open = newest.filter((point) => rollbackState(point).canRollBack);
  const finished = newest.filter((point) => !rollbackState(point).canRollBack);
  return el("div", { class: "stack" },
    open.length ? pointList(open, disabled) : el("p", {}, "Nothing is left to roll back."),
    finished.length > 0 && el("details", { class: "gw-more" }, el("summary", {}, `Show ${plural(finished.length, "finished rollback point")}`), pointList(finished, disabled),
      hidden > 0 && el("p", { class: "small muted" }, `${plural(hidden, "older finished rollback point")} not shown.`)));
}
