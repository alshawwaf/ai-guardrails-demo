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
  const tabs = initTabs(tablist, {
    onChange: (tab) => {
      remember(tab.dataset.pane);
      // On a phone the list is a scrolling row. scrollIntoView would also move the page.
      tablist.scrollLeft = tab.offsetLeft - (tablist.clientWidth - tab.offsetWidth) / 2;
    },
  });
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

  watchChanges(form);
}

/** Say which services have changes that are not saved, and ask before they are lost. */
function watchChanges(form) {
  const status = document.getElementById("settings-changes");
  const fields = [...form.elements].filter((field) => field.name);
  const isEdited = (field) => (field.type === "checkbox" ? field.checked !== field.defaultChecked : field.value !== field.defaultValue);
  // After a refused save the page shows values that are not saved and that it cannot tell apart.
  const refused = "refused" in form.dataset;
  const idle = refused ? "These changes are not saved yet." : status.textContent;

  const show = () => {
    const edited = new Set(fields.filter(isEdited).map((field) => field.closest(".sp-pane").dataset.pane));
    const names = [];
    for (const tab of form.querySelectorAll(".sp-item")) {
      const on = edited.has(tab.dataset.pane);
      tab.classList.toggle("is-edited", on);
      if (on) names.push(tab.querySelector(".settings-tabs__name").textContent);
    }
    const text = names.length && !refused ? `Not saved yet: ${names.join(", ")}.` : idle;
    if (status.textContent !== text) status.textContent = text; // it is read aloud on every change
  };

  form.addEventListener("input", (event) => {
    // The server deletes a marked key and ignores a new one, so offer only one of the two.
    const secret = event.target.dataset.clears && document.getElementById(event.target.dataset.clears);
    if (secret) {
      secret.disabled = event.target.checked;
      if (secret.disabled) secret.value = "";
    }
    show();
  });
  show();

  let submitting = false;
  form.addEventListener("submit", () => { submitting = true; });
  window.addEventListener("beforeunload", (event) => {
    if (!submitting && (refused || fields.some(isEdited))) event.preventDefault();
  });
}
