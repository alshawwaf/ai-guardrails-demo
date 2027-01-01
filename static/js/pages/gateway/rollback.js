// Roll back what a plan changed: the list of rollback points, the question before, the progress
// and what is left afterwards.

import { openDialog } from "../../components/dialog.js";
import { callout, pill } from "../../components/status.js";
import { el, setBusy } from "../../core/dom.js";
import { errorBlock, factList, textList } from "./blocks.js";
import { followChange, rollBack } from "./change.js";
import { createProgress } from "./progress.js";
import { currentStatus, pageUrl } from "./state.js";
import { clockTime, rollbackOutcome, rollbackState } from "./words.js";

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
    const { tone, title, text } = rollbackOutcome(result);
    parts.push(callout(tone, title, el("p", {}, text)));
  }
  (result.warnings || []).forEach((warning) => parts.push(callout("warn", null, el("p", {}, warning))));
  const byHand = (job.steps || []).filter((step) => step.status === "manual");
  if (byHand.length) parts.push(callout("warn", "You do this by hand", textList(byHand.map((step) => step.title))));
  if (left && rollbackState(left.status).canRollBack && (left.undo || []).length) {
    parts.push(el("div", { class: "stack stack--tight" }, el("h3", {}, "Still to undo"), undoList(left.undo)));
  }
  return parts;
}

/** Follow a rollback that already runs on the server, and show how it ended. */
export async function resumeRollback(container, job) {
  const { rollback_id: rollbackId } = job.target;
  const progress = createProgress(`Rollback ${rollbackId}`);
  container.replaceChildren(progress.element);
  const end = await followChange(job.id, progress);
  container.replaceChildren(...outcome(rollbackId, end), progress.element);
}

// ------------------------------------------------------------------ the question before

function questionBody(point, choice) {
  const state = rollbackState(point.status);
  const installs = Boolean(point.consent && point.consent.installs);
  const install = installs && el("input", { type: "checkbox", checked: true });
  const agree = el("input", { type: "checkbox" });
  const consentText = el("div", {});
  const consentLabel = el("span", {});

  const drawConsent = () => {
    const consent = install && !install.checked ? point.consent_without_install : point.consent;
    consentText.replaceChildren(textList(consent.text));
    consentLabel.textContent = consent.checkbox;
    agree.checked = false;
    choice.change({ install: Boolean(install && install.checked), agreed: false });
  };
  if (install) install.addEventListener("change", drawConsent);
  agree.addEventListener("change", () => choice.change({ install: Boolean(install && install.checked), agreed: agree.checked }));
  drawConsent();

  return el("div", { class: "stack" },
    factList([["Gateway", point.gateway], ["Policy package", point.package], ["Saved", clockTime(point.created_at)], ["State", state.label]]),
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

  let choice = { install: true, agreed: false };
  const errors = el("div", {});
  const close = el("button", { class: "btn", type: "button", "data-dialog-close": true }, "Cancel");
  const start = el("button", { class: "btn btn--danger-solid", type: "button", disabled: true }, "Roll back");
  const body = questionBody(point, { change: (next) => { choice = next; start.disabled = !next.agreed; } });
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
      content.replaceChildren(...outcome(point.id, end), progress.element);
    } else {
      errors.replaceChildren(errorBlock(end.error, { actions: false }));
      setBusy(start, false);
    }
  });
  openDialog({ title: `Roll back ${point.id}`, body: content, actions: [close, start] });
}

// ------------------------------------------------------------------ the list

/** The rollback points of this management server, the newest first. */
export function rollbackList(points, { disabled = false } = {}) {
  return el("ul", { class: "gw-points" }, [...points].reverse().map((point) => {
    const state = rollbackState(point.status);
    return el("li", { class: "gw-point", dataset: { rollback: point.id, status: point.status } },
      el("div", { class: "gw-point__body" },
        el("p", { class: "cluster" }, el("strong", { class: "mono" }, point.id), pill(state.label, { tone: state.tone })),
        el("p", { class: "small muted" }, [clockTime(point.created_at), point.gateway, point.summary].filter(Boolean).join(" · ")),
        state.text && el("p", { class: "small" }, state.text)),
      state.canRollBack && el("button", { class: "btn btn--danger btn--sm", type: "button", disabled, onclick: () => openRollback(point.id) }, `Roll back ${point.id}`));
  }));
}
