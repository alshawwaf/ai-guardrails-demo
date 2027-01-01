// A button that copies a text and says whether it worked.

import { announce, el } from "../../core/dom.js";
import { icon } from "../icons.js";

async function copyText(text, near) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    // The clipboard needs https. In a lab the app often runs on plain http, so use the old way.
    const area = el("textarea", { class: "sr-only", readonly: true, "aria-hidden": "true" });
    area.value = text;
    near.after(area);
    area.select();
    const worked = document.execCommand("copy");
    area.remove();
    near.focus();
    return worked;
  }
}

/** @param {() => string} read gives the text when the button is pressed */
export function copyButton(label, read, { small = true } = {}) {
  const word = el("span", {}, label);
  const button = el("button", { class: `btn${small ? " btn--sm" : ""}`, type: "button" }, icon("copy"), word);
  let timer = null;
  button.addEventListener("click", async () => {
    const said = (await copyText(read(), button)) ? "Copied" : "Copying is blocked";
    word.textContent = said;
    announce(said);
    clearTimeout(timer);
    timer = setTimeout(() => { word.textContent = label; }, 2000);
  });
  return button;
}
