// Logs: every saved run, filtered and sorted by the server. New runs are announced beside the
// heading and only join the table when the reader asks for them, so nothing moves while reading.

import { createPagination } from "../components/data-table.js";
import { icon } from "../components/icons.js";
import { initMenu } from "../components/menu.js";
import { toast } from "../components/toast.js";
import { api, isSignedOut } from "../core/api.js";
import { announce, el, qs, setBusy, uniqueId } from "../core/dom.js";
import { downloadFile } from "../core/download.js";
import { formatCount, plural } from "../core/format.js";
import { withinTime } from "../core/patience.js";
import { latestOnly, poll } from "../core/poll.js";
import { formatWhen } from "../domain/runs.js";
import { deleteMatching, deleteRun } from "./logs/deletion.js";
import { createFilterBar } from "./logs/filter-bar.js";
import { createRunPanel } from "./logs/panel.js";
import { NO_FILTERS, PAGE_SIZES, compareLists, filterParams, isFiltered, listParams, readQuery, writeQuery } from "./logs/query.js";
import { createRunTable } from "./logs/table.js";

const CHECK_EVERY = 10000;
const idsOf = (rows) => rows.map((run) => run.id);

export function init() {
  let query = readQuery(window.location.search);
  let rows = [];
  let shown = null; // {total, ids, at} of the list on screen, null while there is none
  let counts = null; // {verdicts, kinds} of the last answer
  let values = { kinds: [], providers: [], models: [], attack_vectors: [] };
  let wasHidden = false;

  const news = qs("#logs-news");
  const filters = createFilterBar({
    onChange: (change, { typing = false } = {}) => go({ ...change, page: 1 }, { replace: typing }),
  });
  const table = createRunTable({
    onSort: (sort) => go({ sort, page: 1 }),
    onPreview: (run) => openRun(run.id),
    onDelete: (run) => removeOne(run),
  });
  const panel = createRunPanel({
    onStep: (by) => openRun(rows[rows.findIndex((run) => run.id === panel.openId) + by]?.id),
    onDelete: (run) => removeOne(run),
    onClose: (id) => { table.select(null); table.focusRun(id); },
  });
  const pagination = createPagination({
    onPage: (page) => { go({ page }); qs("#logs").scrollIntoView({ block: "start" }); },
  });
  const perPage = el("select", { class: "select logs-size", id: uniqueId("logs"), onchange: () => go({ per_page: Number(perPage.value), page: 1 }) },
    PAGE_SIZES.map((size) => el("option", { value: size }, size)));
  pagination.element.firstElementChild.after(el("label", { class: "logs-per-page" }, "Runs per page", perPage));
  pagination.element.hidden = true; // until there are runs
  const actions = createActions({ onExport: exportRuns, onDelete: removeMatching });

  qs("#logs-actions").append(...actions.nodes);
  qs("#logs").append(filters.element, table.element, pagination.element);

  // ---- the list

  const askForList = (newer) => withinTime((signal) => api.get("/api/logs", { params: listParams(query), signal }), { signal: newer });
  const fetchList = latestOnly(askForList);
  const fetchNews = latestOnly(askForList);

  function go(change, { replace = false } = {}) {
    query = { ...query, ...change };
    const address = `${window.location.pathname}${writeQuery(query)}`;
    if (replace) history.replaceState(null, "", address);
    else history.pushState(null, "", address);
    return load();
  }

  async function load({ markNew = false } = {}) {
    fetchNews.cancel();
    drawControls();
    table.setLoading();
    try {
      const answer = await fetchList();
      if (!answer) return; // a newer request is on its way
      const last = answer.pagination.total_pages;
      if (last > 0 && query.page > last) { // the last run of the last page was deleted
        await go({ page: last }, { replace: true });
        return;
      }
      draw(answer, { markNew });
    } catch (error) {
      if (isSignedOut(error)) return;
      shown = counts = null;
      rows = [];
      panel.close();
      pagination.element.hidden = true;
      actions.update(null);
      showNews();
      drawControls();
      table.setError(error.message, () => load());
    }
  }

  function draw(answer, { markNew }) {
    const before = new Set(shown?.ids);
    rows = answer.logs;
    counts = answer.counts;
    const total = answer.pagination.total_logs;
    shown = { total, ids: idsOf(rows), at: new Date() };

    const nothingSaved = total === 0 && !isFiltered(query);
    table.setEmpty(nothingSaved
      ? { title: "No runs yet", text: "Every prompt you send is saved here with its result.", action: el("a", { class: "btn btn--primary", href: "/playground" }, "Open the Playground") }
      : { title: "No runs match these filters", text: "Change the filters, or clear them to see every run.", action: el("button", { class: "btn", type: "button", onclick: clearFilters }, "Clear filters") });
    table.setRows(rows);
    if (markNew) table.markNew(new Set(shown.ids.filter((id) => !before.has(id))));
    filters.element.hidden = nothingSaved;
    pagination.element.hidden = total === 0;
    const first = (query.page - 1) * query.per_page + 1;
    pagination.update({
      page: query.page, totalPages: answer.pagination.total_pages,
      text: `${formatCount(first)} to ${formatCount(first + rows.length - 1)} of ${plural(total, "run")}`,
    });
    qs("#logs-actions").hidden = nothingSaved;
    actions.update(total, isFiltered(query));
    drawControls();
    showNews();
    if (panel.openId && !shown.ids.includes(panel.openId)) panel.close();
    table.select(panel.openId);
    loadValues();
  }

  function drawControls() {
    filters.update(query, { values, counts: counts?.verdicts });
    table.setSort(query.sort);
    perPage.value = String(query.per_page);
  }

  // The values that occur in the data. Without them the menus offer less, and everything else works.
  const fetchValues = latestOnly((signal) => api.get("/api/logs/filters", { signal }));
  async function loadValues() {
    const answer = await fetchValues().catch(() => null);
    if (!answer) return;
    values = answer;
    drawControls();
  }

  function clearFilters() {
    go({ ...NO_FILTERS, page: 1 });
    filters.focus();
  }

  // ---- new runs

  async function check() {
    const returned = wasHidden;
    wasHidden = document.hidden;
    if (!shown || table.element.hasAttribute("aria-busy")) return;
    try {
      const answer = await fetchNews();
      if (!answer || !shown) return;
      const { added, changed } = compareLists(shown, { total: answer.pagination.total_logs, ids: idsOf(answer.logs) },
        { newestFirst: query.sort === "-time" && query.page === 1 });
      // Nobody is reading an empty list, or one they have just come back to.
      const nobodyReads = shown.total === 0 || (returned && !panel.openId && !document.querySelector("dialog:modal") && query.page === 1);
      if (changed && nobodyReads) draw(answer, { markNew: shown.total > 0 });
      else if (changed) showNews(added ? plural(added, "new run") : "The list has changed");
      else showNews();
    } catch (error) {
      if (!isSignedOut(error) && shown) showProblem(error);
    }
  }

  function showNews(text = null) {
    if (news.textContent === (text || "") && !news.dataset.problem) return;
    delete news.dataset.problem;
    news.replaceChildren(...(text ? [el("button", { class: "logs-new", type: "button", title: "Show it in the table", onclick: showNewRuns }, icon("up"), text)] : []));
  }

  function showProblem(error) {
    const text = `Not up to date since ${formatWhen(shown.at)}`;
    if (news.dataset.problem === text) return;
    news.dataset.problem = text;
    news.replaceChildren(el("span", { class: "pill pill--failed tone-warn", title: error.message }, icon("error"), text));
  }

  function showNewRuns() {
    query = { ...query, page: 1 };
    history.replaceState(null, "", `${window.location.pathname}${writeQuery(query)}`);
    load({ markNew: true }).then(() => {
      announce("The list is up to date.");
      table.element.focus({ preventScroll: true }); // the button is gone
    });
  }

  // ---- what can be done with runs

  function openRun(id) {
    const index = rows.findIndex((run) => run.id === id);
    if (index < 0) return;
    table.select(id);
    table.reveal(id);
    panel.open(id, { first: index === 0, last: index === rows.length - 1 });
  }

  async function removeOne(run) {
    const index = rows.findIndex((row) => row.id === run.id);
    if (!await deleteRun(run)) return;
    await load();
    table.focusRun((rows[index] || rows.at(-1))?.id); // the run that took its place
  }

  async function removeMatching(button) {
    if (!setBusy(button, true)) return;
    const changed = await deleteMatching(query);
    setBusy(button, false);
    if (changed) await go({ page: 1 }, { replace: true });
  }

  async function exportRuns(format, button) {
    if (!setBusy(button, true)) return;
    try {
      const name = await downloadFile(`/api/logs/export/${format}`, {
        params: { ...filterParams(query), sort: query.sort }, fallbackName: `guardrails_logs.${format}`,
      });
      toast(`Saved as ${name}. The file holds the full prompts${format === "json" ? " and replies" : ""}.`, "success");
    } catch (error) {
      if (!isSignedOut(error)) toast(error.message, "error");
    } finally {
      setBusy(button, false);
    }
  }

  window.addEventListener("popstate", () => {
    query = readQuery(window.location.search);
    load();
  });
  document.addEventListener("visibilitychange", () => { if (document.hidden) wasHidden = true; });
  poll(check, CHECK_EVERY);
  return load();
}

/** Export menu and delete button. They act on every run the filters show, not on one page of it. */
function createActions({ onExport, onDelete }) {
  const id = uniqueId("logs-export");
  const item = (format, text) => el("button", { class: "menu__item", type: "button", onclick: () => onExport(format, button) }, text);
  const button = el("button", { class: "btn", type: "button", "aria-controls": id, disabled: true }, icon("download"), "Export", icon("chevron"));
  button.lastElementChild.classList.add("menu__chevron");
  const list = el("div", { class: "menu__panel menu__panel--end", id }, item("csv", "CSV, for a spreadsheet"), item("json", "JSON, with every field"));
  initMenu(button, list);
  const label = el("span", {}, "Delete all");
  const remove = el("button", { class: "btn btn--danger", type: "button", disabled: true, onclick: () => onDelete(remove) }, icon("trash"), label);
  return {
    nodes: [el("div", { class: "menu" }, button, list), remove],
    /** @param {number|null} total null: not known, because the list did not load */
    update(total, filtered = false) {
      button.disabled = remove.disabled = !total;
      label.textContent = filtered && total ? `Delete these ${formatCount(total)}` : "Delete all";
    },
  };
}
