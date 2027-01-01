// Dialogs on the native <dialog>: the browser keeps the focus inside, closes it with Escape and
// gives the focus back. This adds the head, the foot, a click beside the dialog, and a result.

import { el, uniqueId } from "../core/dom.js";
import { icon } from "./icons.js";

/** Close buttons ([data-dialog-close]) and a click on the backdrop, for a <dialog> in a template. */
export function wireDialog(dialog) {
  if (dialog.dataset.wired) return dialog;
  dialog.dataset.wired = "true";

  dialog.addEventListener("click", (event) => {
    if (event.target.closest("[data-dialog-close]")) dialog.close();
  });
  // Only when the press also started on the backdrop: selecting text may end outside.
  let pressedBackdrop = false;
  dialog.addEventListener("pointerdown", (event) => { pressedBackdrop = isBackdrop(dialog, event); });
  dialog.addEventListener("click", (event) => {
    if (pressedBackdrop && isBackdrop(dialog, event)) dialog.close();
    pressedBackdrop = false;
  });
  return dialog;
}

function isBackdrop(dialog, event) {
  if (event.target !== dialog) return false;
  const box = dialog.getBoundingClientRect();
  return event.clientX < box.left || event.clientX > box.right || event.clientY < box.top || event.clientY > box.bottom;
}

/**
 * Open a dialog built from nodes. It is removed from the page when it closes.
 * @param {{title: string, body: Node|Node[]|string, actions?: Node[], size?: "sm"|"md"|"lg", onClose?: (returnValue: string) => void}} options
 * @returns {HTMLDialogElement}
 */
export function openDialog({ title, body, actions = [], size = "md", onClose }) {
  const titleId = uniqueId("dialog-title");
  const dialog = el("dialog", { class: `dialog dialog--${size}`, "aria-labelledby": titleId },
    el("div", { class: "dialog__head" },
      el("h2", { class: "dialog__title", id: titleId }, title),
      el("button", { class: "btn btn--ghost btn--icon btn--sm", type: "button", "aria-label": "Close", "data-dialog-close": true }, icon("close"))),
    el("div", { class: "dialog__body", tabindex: "0", role: "group", "aria-labelledby": titleId }, body),
    actions.length > 0 && el("div", { class: "dialog__foot" }, actions));

  wireDialog(dialog);
  dialog.addEventListener("close", () => {
    onClose?.(dialog.returnValue);
    dialog.remove();
  });
  document.body.append(dialog);
  dialog.showModal();
  return dialog;
}

/**
 * Ask before something that cannot be undone. Resolves to true only when the user confirms.
 * The safe button has the focus.
 * @param {{title: string, message: string|Node, confirmLabel: string, danger?: boolean}} options
 */
export function confirmDialog({ title, message, confirmLabel, danger = true }) {
  return new Promise((resolve) => {
    const button = (label, cls, value) => el("button", { class: `btn ${cls}`, type: "button", onclick: () => dialog.close(value) }, label);
    const cancel = button("Cancel", "", "");
    const dialog = openDialog({
      title,
      size: "sm",
      body: typeof message === "string" ? el("p", {}, message) : message,
      actions: [cancel, button(confirmLabel, danger ? "btn--danger-solid" : "btn--primary", "confirmed")],
      onClose: (value) => resolve(value === "confirmed"),
    });
    cancel.focus();
  });
}
