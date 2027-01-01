// A small group of buttons where one is chosen, with its label.

import { el } from "../../core/dom.js";

/**
 * @param {string} label
 * @param {[string, string, string][]} options value, name, and a help text; the first one is chosen at the start
 * @param {(value: string) => void} [onChange] only for a choice of the user
 */
export function createChoice(label, options, onChange) {
  let value = options[0][0];
  const draw = () => buttons.forEach((button, i) => button.setAttribute("aria-pressed", String(options[i][0] === value)));
  const buttons = options.map(([id, name, help]) => el("button", { class: "btn", type: "button", title: help, onclick: () => {
    if (value === id) return;
    value = id;
    draw();
    onChange?.(value);
  } }, name));
  draw();
  return {
    group: el("fieldset", { class: "run-group" }, el("legend", { class: "field__label" }, label), el("div", { class: "segmented", role: "group", "aria-label": label }, buttons)),
    buttons,
    get value() { return value; },
    set(next) { value = next; draw(); },
  };
}
