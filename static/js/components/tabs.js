// Tabs for markup in a template or built by a page:
//   <div role="tablist" class="tabs"><button role="tab" class="tab" id="t1" aria-controls="p1">…
//   <section role="tabpanel" id="p1">…
// Arrow keys move between tabs; only the chosen tab is in the tab order.

import { qsa } from "../core/dom.js";

/** Tab to move to. Left and right for a row of tabs, up and down for a column. */
export function tabTarget(key, current, count, vertical = false) {
  const [back, forward] = vertical ? ["ArrowUp", "ArrowDown"] : ["ArrowLeft", "ArrowRight"];
  if (key === forward) return (current + 1) % count;
  if (key === back) return (current - 1 + count) % count;
  if (key === "Home") return 0;
  if (key === "End") return count - 1;
  return null;
}

/**
 * @param {HTMLElement} tablist
 * @param {{onChange?: (tab: HTMLElement) => void}} [options]
 * @returns {{select: (tab: HTMLElement|string) => void, selected: () => HTMLElement}} a string is a tab id
 */
export function initTabs(tablist, { onChange } = {}) {
  const tabs = qsa("[role=tab]", tablist);
  const panelOf = (tab) => document.getElementById(tab.getAttribute("aria-controls"));
  const selected = () => tabs.find((tab) => tab.getAttribute("aria-selected") === "true");

  const show = (chosen) => {
    for (const tab of tabs) {
      const on = tab === chosen;
      tab.setAttribute("aria-selected", String(on));
      tab.tabIndex = on ? 0 : -1;
      const panel = panelOf(tab);
      if (panel) panel.hidden = !on;
    }
  };
  const select = (target) => {
    const tab = typeof target === "string" ? tabs.find((candidate) => candidate.id === target) : target;
    if (!tab || tab === selected()) return;
    show(tab);
    onChange?.(tab);
  };

  for (const tab of tabs) {
    panelOf(tab)?.setAttribute("aria-labelledby", tab.id);
    tab.addEventListener("click", () => select(tab));
  }
  tablist.addEventListener("keydown", (event) => {
    const vertical = tablist.getAttribute("aria-orientation") === "vertical";
    const next = tabTarget(event.key, tabs.indexOf(document.activeElement), tabs.length, vertical);
    if (next === null) return;
    event.preventDefault();
    tabs[next].focus();
    select(tabs[next]);
  });
  show(selected() || tabs[0]);
  return { select, selected };
}
