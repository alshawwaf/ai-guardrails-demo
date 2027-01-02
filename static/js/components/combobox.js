// A text field with a list to choose from. Typing filters the list, arrow keys move in it,
// Enter chooses, Escape puts the chosen value back. Follows the ARIA combobox pattern.

import { append, el, uniqueId } from "../core/dom.js";
import { icon } from "./icons.js";
import { nextIndex } from "./menu.js";

/** Options that contain every word of the query, in any order. */
export function filterOptions(options, query) {
  const words = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
  if (!words.length) return options;
  return options.filter((option) => {
    const text = `${option.label} ${option.value}`.toLowerCase();
    return words.every((word) => text.includes(word));
  });
}

/**
 * @param {{label: string, options?: {value: string, label: string}[], value?: string,
 *   placeholder?: string, emptyText?: string, onChange?: (value: string) => void}} settings
 *   `label` names the field for screen readers; use `input.id` to connect a visible <label>.
 * @returns {{element: HTMLElement, input: HTMLInputElement, value: string, setOptions: Function, setDisabled: Function}}
 */
export function createCombobox({ label, options = [], value = "", placeholder = "", emptyText = "No match", onChange }) {
  const listId = uniqueId("listbox");
  let all = options;
  let shown = [];
  let chosen = value;
  let active = -1;

  const input = el("input", {
    class: "input", type: "text", id: uniqueId("combobox"), role: "combobox", autocomplete: "off", spellcheck: "false", placeholder,
    "aria-label": label, "aria-autocomplete": "list", "aria-expanded": "false", "aria-controls": listId,
  });
  const list = el("div", { class: "combobox__list", id: listId, role: "listbox", "aria-label": label, hidden: true });
  const toggle = el("button", { class: "combobox__toggle", type: "button", tabindex: "-1", "aria-hidden": "true" }, icon("chevron"));
  const element = el("div", { class: "combobox" }, input, toggle, list);

  const isOpen = () => !list.hidden;
  const labelOf = (wanted) => all.find((option) => option.value === wanted)?.label ?? wanted;
  const showChosen = () => { input.value = labelOf(chosen); };

  const setActive = (index) => {
    active = index;
    [...list.children].forEach((node, i) => node.classList.toggle("is-active", i === index));
    const node = index >= 0 ? list.children[index] : null;
    if (node) {
      input.setAttribute("aria-activedescendant", node.id);
      node.scrollIntoView({ block: "nearest" });
    } else input.removeAttribute("aria-activedescendant");
  };
  const render = (query) => {
    shown = filterOptions(all, query);
    list.replaceChildren();
    append(list, shown.map((option, i) => el("div", {
      class: "combobox__option", role: "option", id: `${listId}-${i}`, "aria-selected": String(option.value === chosen),
      onclick: () => choose(option),
    }, option.label, icon("check"))));
    if (!shown.length) list.append(el("div", { class: "combobox__empty", role: "option", "aria-disabled": "true" }, emptyText));
  };
  const open = (query = "") => {
    if (input.disabled) return;
    render(query);
    list.hidden = false;
    input.setAttribute("aria-expanded", "true");
    setActive(query ? (shown.length ? 0 : -1) : shown.findIndex((option) => option.value === chosen));
  };
  const close = () => {
    list.hidden = true;
    input.setAttribute("aria-expanded", "false");
    setActive(-1);
  };
  const choose = (option) => {
    const isNew = option.value !== chosen;
    chosen = option.value;
    showChosen();
    close();
    if (isNew) onChange?.(chosen);
  };

  input.addEventListener("click", () => { if (!isOpen()) { input.select(); open(); } });
  input.addEventListener("input", () => open(input.value));
  input.addEventListener("blur", () => { close(); showChosen(); });
  input.addEventListener("keydown", (event) => {
    if (event.isComposing) return;
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      if (!isOpen()) open();
      else if (shown.length) setActive(nextIndex(event.key, active, shown.length));
    } else if (event.key === "Enter" && isOpen()) {
      event.preventDefault();
      if (shown[active]) choose(shown[active]);
    } else if (event.key === "Escape" && isOpen()) {
      event.preventDefault(); // the first Escape closes the list, not the dialog around it
      event.stopPropagation();
      close();
      showChosen();
    }
  });
  // Keep the focus in the field while the mouse is used in the list.
  for (const part of [list, toggle]) part.addEventListener("pointerdown", (event) => event.preventDefault());
  for (const part of [list, toggle]) part.addEventListener("mousedown", (event) => event.preventDefault());
  toggle.addEventListener("click", () => { input.focus(); if (isOpen()) close(); else open(); });

  showChosen();
  return {
    element,
    input,
    get value() { return chosen; },
    /** Set the value from code. onChange is not called. */
    set value(next) { chosen = next; showChosen(); },
    /** New options. Keeps the value when it is still offered, else takes `fallback`. */
    setOptions(next, fallback = "") {
      all = next;
      if (!all.some((option) => option.value === chosen)) chosen = fallback;
      if (isOpen()) open(input.value);
      else showChosen();
    },
    setDisabled(disabled) {
      input.disabled = disabled;
      toggle.disabled = disabled;
      if (disabled) close();
    },
  };
}
