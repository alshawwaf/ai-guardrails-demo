// The approval of a plan: what the user agrees to, and the button.

import { el, setBusy, uniqueId } from "../../core/dom.js";
import { textList } from "./blocks.js";

const PHRASE = "APPROVE";

/**
 * The button stays off after it is pressed. Only `unlock` turns it on again, when the server has
 * said that nothing was started.
 * @param {object} plan with its `consent` from the server
 * @param {{label: string, onApprove: (body: object) => Promise<void>}} options
 * @returns {{element: HTMLElement, unlock: () => void}}
 */
export function approvalForm(plan, { label, onApprove }) {
  const consent = plan.consent;
  const ids = { box: uniqueId("approve"), word: uniqueId("approve"), name: uniqueId("approve") };
  const box = el("input", { type: "checkbox", id: ids.box });
  const word = el("input", { class: "input mono", id: ids.word, autocomplete: "off", spellcheck: "false", maxlength: "16" });
  const name = el("input", { class: "input", id: ids.name, autocomplete: "name", maxlength: "100" });
  const button = el("button", { class: "btn btn--primary btn--lg", type: "submit", disabled: true }, label);

  const isComplete = () => box.checked && word.value.trim() === PHRASE;
  const lock = (locked) => {
    [box, word, name].forEach((input) => { input.disabled = locked; });
    setBusy(button, locked);
    button.disabled = locked || !isComplete();
  };
  const refresh = () => { button.disabled = !isComplete(); };
  box.addEventListener("change", refresh);
  word.addEventListener("input", refresh);

  const element = el("form", { class: "stack", autocomplete: "off", onsubmit: async (event) => {
    event.preventDefault();
    if (button.disabled) return;
    lock(true);
    await onApprove({ plan_id: plan.plan_id, typed: word.value.trim(), acknowledge: box.checked, approver: name.value.trim() });
  } },
    textList(consent.text),
    el("label", { class: "check gw-consent", for: ids.box }, box, consent.checkbox),
    el("div", { class: "gw-row" },
      el("div", { class: "field" }, el("label", { class: "field__label", for: ids.word }, `Type ${PHRASE} to confirm`), word),
      el("div", { class: "field" }, el("label", { class: "field__label", for: ids.name }, "Your name (optional, for the log)"), name)),
    el("div", {}, button));
  return { element, unlock: () => lock(false) };
}
