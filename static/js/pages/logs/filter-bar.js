// The filters above the table: search, menus, days, and a row of results with their numbers.

import { icon } from "../../components/icons.js";
import { append, el, qs, uniqueId } from "../../core/dom.js";
import { formatCount, formatWhen } from "../../core/format.js";
import { detectorInfo } from "../../domain/detectors.js";
import { providerLabel } from "../../domain/providers.js";
import { KIND_IDS, kindLabel } from "../../domain/runs.js";
import { verdictInfo } from "../../domain/verdicts.js";
import { NO_FILTERS, RESULT_IDS, TIME_SPANS, isFiltered } from "./query.js";

const TYPING_PAUSE = 300;
const DAYS = "days"; // the choice in the time menu that shows the two date fields
const SINCE = "since"; // the one that a link of the Dashboard adds

const localDay = (date = new Date()) => [date.getFullYear(), date.getMonth() + 1, date.getDate()]
  .map((part) => String(part).padStart(2, "0")).join("-");

/** The choices for "Source": every one that occurs, and first all without the benchmark, when that
    leaves something out and something over. */
export function kindChoices(kinds, chosen) {
  const choices = KIND_IDS.filter((id) => kinds.includes(id) || chosen === id).map((id) => [id, kindLabel(id)]);
  if (kinds.includes("benchmark") && kinds.length > 1) choices.unshift(["playground,gateway", "All but Benchmark"]);
  if (chosen && !choices.some(([value]) => value === chosen)) {
    choices.push([chosen, chosen.split(",").map(kindLabel).join(", ")]);
  }
  return choices;
}

/** Choices for a value of the data, sorted by what people read. The chosen one is always there. */
export function valueChoices(values, chosen, label = (value) => value) {
  const all = chosen && !values.includes(chosen) ? [...values, chosen] : values;
  return all.map((value) => [value, label(value)]).sort((a, b) => a[1].localeCompare(b[1], "en"));
}

/** @param {{onChange: (change: object, options?: {typing?: boolean}) => void}} settings */
export function createFilterBar({ onChange }) {
  const search = el("input", { class: "input", type: "search", id: uniqueId("logs"), maxlength: 200, placeholder: "Prompt, error, model or run ID", autocomplete: "off", spellcheck: "false" });
  const time = menu("Time", "range", (value) => onChange(value === DAYS
    ? { range: "", since: "", start_date: localDay(), end_date: localDay() }
    : { range: value, since: "", start_date: "", end_date: "" }));
  const kind = menu("Source", "kind", (value) => onChange({ kind: value ? value.split(",") : [] }));
  const provider = menu("Provider", "provider", (value) => onChange({ provider: value }));
  const model = menu("Model", "model", (value) => onChange({ model: value }));
  const detector = menu("Detector", "attack_vector", (value) => onChange({ attack_vector: value }));
  const from = day("From", (value) => onChange(value && to.input.value < value ? { start_date: value, end_date: value } : { start_date: value }));
  const to = day("To, included", (value) => onChange(value && from.input.value > value ? { start_date: value, end_date: value } : { end_date: value }));
  const days = el("div", { class: "logs-days", hidden: true }, from.element, to.element);

  const more = el("button", { class: "btn logs-more", type: "button", "aria-expanded": "false", onclick: () => more.setAttribute("aria-expanded", String(more.getAttribute("aria-expanded") !== "true")) });
  const results = el("div", { class: "logs-results", role: "group", "aria-label": "Result" });
  const clear = el("button", { class: "btn btn--ghost btn--sm", type: "button", onclick: () => { sent = null; onChange({ ...NO_FILTERS }); search.focus(); } }, icon("close"), "Clear filters");

  let pause = null;
  let sent = null; // the text of the last query
  const searchNow = (typing) => {
    clearTimeout(pause);
    const text = search.value.trim();
    if (text === sent) return;
    sent = text;
    onChange({ q: text }, { typing });
  };
  search.addEventListener("input", () => { clearTimeout(pause); pause = setTimeout(searchNow, TYPING_PAUSE, true); });
  search.addEventListener("keydown", (event) => { if (event.key === "Enter") searchNow(false); });

  const element = el("div", { class: "logs-filters" },
    el("div", { class: "logs-filters__search field" },
      el("label", { class: "field__label", for: search.id }, "Search"),
      el("div", { class: "input-icon" }, icon("search"), search)),
    more,
    el("div", { class: "logs-filters__menus" }, time.element, kind.element, provider.element, model.element, detector.element, days),
    el("div", { class: "logs-filters__results" }, results, clear));

  return {
    element,
    focus: () => search.focus(),
    /** Show a query, with the values that occur in the data and the numbers of the last answer
        (counts is null when it failed). */
    update(query, { values, counts }) {
      // An answer can arrive while somebody types. Their text stays, unless the query was changed elsewhere.
      if (query.q !== sent) {
        clearTimeout(pause);
        search.value = sent = query.q;
      }
      const hasDays = Boolean(query.start_date || query.end_date);
      const since = query.since ? [[SINCE, `Since ${formatWhen(query.since)}`]] : [];
      time.set([...since, ...Object.entries(TIME_SPANS), [DAYS, "Choose days"]],
        hasDays ? DAYS : query.since ? SINCE : query.range, "Any time");
      kind.set(kindChoices(values.kinds, query.kind.join()), query.kind.join(), "All");
      provider.set(valueChoices(values.providers, query.provider, providerLabel), query.provider, "All");
      model.set(valueChoices(values.models, query.model), query.model, "All");
      // A link can have another spelling of a name in the menu. Both find the same runs.
      const nameOf = (type) => detectorInfo(type).label;
      const wanted = query.attack_vector && (values.attack_vectors.find((type) => nameOf(type) === nameOf(query.attack_vector)) ?? query.attack_vector);
      detector.set(valueChoices(values.attack_vectors, wanted, nameOf), wanted, "All");
      days.hidden = !hasDays;
      from.input.value = query.start_date;
      to.input.value = query.end_date;
      const inMenus = ["range", "since", "start_date", "provider", "model", "attack_vector"].filter((name) => query[name]).length + (query.kind.length ? 1 : 0);
      more.replaceChildren(inMenus ? `Filters (${inMenus})` : "Filters", icon("chevron"));
      clear.hidden = !isFiltered(query);
      results.hidden = !counts;
      if (counts) drawResults(results, query.verdict, counts, (verdict) => onChange({ verdict }));
    },
  };
}

function menu(label, name, onPick) {
  const select = el("select", { class: "select", id: uniqueId("logs"), name, onchange: () => onPick(select.value) });
  let drawn = "";
  return {
    element: el("div", { class: "field" }, el("label", { class: "field__label", for: select.id }, label), select),
    set(choices, chosen, all) {
      const wanted = JSON.stringify([choices, all]);
      if (wanted !== drawn) { // new options would close an open menu
        drawn = wanted;
        select.replaceChildren(...[["", all], ...choices].map(([value, text]) => el("option", { value }, text)));
      }
      select.value = chosen;
      select.classList.toggle("is-set", Boolean(chosen));
    },
  };
}

function day(label, onPick) {
  const input = el("input", { class: "input", type: "date", id: uniqueId("logs"), onchange: () => onPick(input.value) });
  return { input, element: el("div", { class: "field" }, el("label", { class: "field__label", for: input.id }, label), input) };
}

/** One button per result that occurs. Several can be on; "All" turns them off. */
function drawResults(box, chosen, counts, onPick) {
  const focused = box.contains(document.activeElement) ? document.activeElement.dataset.result : null;
  const total = Object.values(counts).reduce((sum, count) => sum + count, 0);
  const button = (id, on, count, next, ...content) => el("button", {
    class: "logs-result", type: "button", "aria-pressed": String(on), dataset: { result: id }, onclick: () => onPick(next),
  }, content, el("span", { class: "logs-result__count" }, formatCount(count)));

  box.replaceChildren();
  append(box, [
    button("all", chosen.length === 0, total, [], "All"),
    RESULT_IDS.filter((id) => counts[id] || chosen.includes(id)).map((id) => {
      const info = verdictInfo(id);
      const on = chosen.includes(id);
      const node = button(id, on, counts[id] || 0, RESULT_IDS.filter((other) => (other === id ? !on : chosen.includes(other))), icon(info.icon), info.label);
      node.classList.add(`tone-${info.tone}`);
      return node;
    }),
  ]);
  if (focused) (qs(`[data-result="${focused}"]`, box) || box.firstElementChild).focus();
}
