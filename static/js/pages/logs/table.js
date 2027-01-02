// The table of runs. The server sorts, because the table holds one page only.

import { createDataTable } from "../../components/data-table.js";
import { icon } from "../../components/icons.js";
import { detectorTag, verdictBadge } from "../../components/status.js";
import { el, qsa } from "../../core/dom.js";
import { formatMoment, formatMs, formatWhen, shorten } from "../../core/format.js";
import { distinctDetectors } from "../../domain/detectors.js";
import { providerLabel } from "../../domain/providers.js";
import { kindLabel, runUrl, scenarioTitle } from "../../domain/runs.js";

const TAGS_SHOWN = 2;
// The first click on a column: the newest and the slowest first, words from A to Z.
const HIGHEST_FIRST = ["time", "duration"];

/** The order after a click on a column. */
export function nextSort(current, key) {
  if (current === key) return `-${key}`;
  if (current === `-${key}`) return key;
  return HIGHEST_FIRST.includes(key) ? `-${key}` : key;
}

/** @param {{onSort: (sort: string) => void, onPreview: (run) => void, onDelete: (run) => void}} actions */
export function createRunTable({ onSort, onPreview, onDelete }) {
  const sorters = {};
  let sort = "";
  const sortable = (key, label) => {
    sorters[key] = el("button", { class: "table__sort", type: "button", onclick: () => onSort(nextSort(sort, key)) }, label, icon("up"));
    return sorters[key];
  };
  const hidden = (text) => el("span", { class: "sr-only" }, text);
  const action = (name, label, run, onclick) => el("button", {
    class: "btn btn--ghost btn--icon btn--sm", type: "button", title: label, dataset: { action: name },
    "aria-label": `${label}: ${shorten(run.prompt, 60)}`, onclick: () => onclick(run),
  }, icon(name));

  const empty = { title: "" }; // read by the table when it has no rows
  const table = createDataTable({
    caption: "Saved runs",
    rowKey: (run) => run.id,
    onOpen: (run) => window.location.assign(runUrl(run.id)),
    empty,
    columns: [
      { key: "preview", label: hidden("Quick view"), size: "fit", render: (run) => action("panel", "Quick view", run, onPreview) },
      { key: "time", label: sortable("time", "Time"), size: "fit", render: (run) => el("time", { datetime: run.created_at, title: formatMoment(run.created_at) }, formatWhen(run.created_at)) },
      { key: "verdict", label: sortable("verdict", "Result"), size: "fit", render: (run) => verdictBadge(run.verdict) },
      { key: "prompt", label: sortable("prompt", "Prompt"), size: "wide", render: promptCell },
      { key: "detectors", label: "Detectors", render: detectorCell },
      { key: "kind", label: sortable("kind", "Source"), size: "fit", render: (run) => kindLabel(run.kind) },
      { key: "model", label: sortable("model", "Model"), render: modelCell },
      { key: "duration", label: sortable("duration", "Time taken"), size: "fit", align: "num", render: (run) => formatMs(run.total_ms) },
      { key: "delete", label: hidden("Delete"), size: "fit", render: (run) => action("trash", "Delete", run, onDelete) },
    ],
  });
  table.element.classList.add("logs-table");
  const rows = () => qsa("tbody tr[data-key]", table.element);

  return {
    ...table,
    setSort(next) {
      sort = next;
      for (const [key, button] of Object.entries(sorters)) {
        const on = sort.replace(/^-/, "") === key;
        if (on) button.closest("th").setAttribute("aria-sort", sort.startsWith("-") ? "descending" : "ascending");
        else button.closest("th").removeAttribute("aria-sort");
      }
    },
    /** What an empty list says: {title, text, action} */
    setEmpty(next) { Object.assign(empty, { text: undefined, action: undefined }, next); },
    markNew(ids) { for (const row of rows()) row.classList.toggle("is-new", ids.has(row.dataset.key)); },
    select(id) {
      for (const row of rows()) {
        if (row.dataset.key === id) row.setAttribute("aria-selected", "true");
        else row.removeAttribute("aria-selected");
      }
    },
    focusRun(id) { rows().find((row) => row.dataset.key === id)?.querySelector("button")?.focus(); },
    reveal(id) { rows().find((row) => row.dataset.key === id)?.scrollIntoView({ block: "nearest" }); },
  };
}

// A link and not a button, so that a run can be opened in a new tab.
function promptCell(run) {
  const scenario = scenarioTitle(run);
  return el("div", {}, el("a", { class: "logs-prompt", href: runUrl(run.id) }, shorten(run.prompt, 240).trim() || "No text"),
    scenario && el("span", { class: "logs-scenario" }, `Scenario: ${scenario}`));
}

function detectorCell(run) {
  const names = distinctDetectors(run.attack_vectors || []);
  if (!names.length) return el("span", { class: "muted" }, "–");
  const rest = names.slice(TAGS_SHOWN);
  return el("div", { class: "logs-tags" }, names.slice(0, TAGS_SHOWN).map(detectorTag),
    rest.length > 0 && el("span", { class: "muted", title: rest.join(", ") }, `+${rest.length}`));
}

function modelCell(run) {
  if (!run.model && !run.provider) return el("span", { class: "muted" }, "–");
  return el("div", { class: "logs-model" },
    el("span", { title: run.model }, run.model || providerLabel(run.provider)),
    run.model && run.provider && el("span", { class: "logs-model__provider" }, providerLabel(run.provider)));
}
