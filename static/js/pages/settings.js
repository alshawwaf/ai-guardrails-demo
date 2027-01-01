// Settings: one form, one pane per service. All panes stay in the page, so Save sends every
// field. The open pane is in the address (#openai), also after saving.

import { initTabs } from "../components/tabs.js";

export function init() {
  const form = document.querySelector(".settings-form");
  const tablist = form?.querySelector("[role=tablist]");
  if (!tablist) return;

  const remember = (pane) => {
    history.replaceState(null, "", `#${pane}`);
    // The browser keeps the #part of the address when the server redirects after Save.
    form.action = `${form.action.split("#")[0]}#${pane}`;
  };
  const tabs = initTabs(tablist, { onChange: (tab) => remember(tab.dataset.pane) });
  const openFromAddress = () => tabs.select(`tab-${window.location.hash.slice(1)}`);
  window.addEventListener("hashchange", openFromAddress);
  openFromAddress();

  // The browser cannot show a message on a field in a hidden pane and would stop Save without a
  // word. "invalid" fires first: open the pane of the first wrong field. It does not bubble.
  let shown = false;
  form.addEventListener("invalid", (event) => {
    const pane = event.target.closest(".sp-pane");
    if (shown || !pane) return;
    shown = true;
    tabs.select(`tab-${pane.dataset.pane}`);
    setTimeout(() => { shown = false; }, 0);
  }, true);

  // Leaving with typed but unsaved text: ask first.
  let submitting = false;
  form.addEventListener("submit", () => { submitting = true; });
  window.addEventListener("beforeunload", (event) => {
    const changed = [...form.elements].some((field) => ("defaultValue" in field && field.value !== field.defaultValue) || (field.type === "checkbox" && field.checked !== field.defaultChecked));
    if (changed && !submitting) event.preventDefault();
  });
}
