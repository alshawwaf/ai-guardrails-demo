// Earlier comparisons. A run of the library is one line. Vendors are told apart by their id, so
// runs of older versions, which used other names, are in the right column.

import { createDataTable, createPagination } from "../../components/data-table.js";
import { confirmDialog } from "../../components/dialog.js";
import { pill } from "../../components/status.js";
import { toast } from "../../components/toast.js";
import { api, isSignedOut, messageOf } from "../../core/api.js";
import { el, qs } from "../../core/dom.js";
import { formatWhen, plural, shorten } from "../../core/format.js";
import { latestOnly } from "../../core/poll.js";
import { EXPECTED, reportedInfo, RESULT_IDS, resultInfo } from "./results.js";

const PER_PAGE = 10;
const COLUMNS = [["guardrails", "Check Point AI Guardrails"], ["azure", "Azure AI Content Safety"], ["llmguard", "LLM Guard"]];

/** What one vendor did in a saved job. */
export function historyResult(entry, vendorId) {
  const vendor = entry.vendors.find((v) => v.id === vendorId);
  if (!vendor) return { text: "–" };
  if (vendor.state === "not_set_up") return { text: "Not set up" };
  const numbers = entry.summary[vendorId];
  if (entry.inputs > 1) {
    const text = RESULT_IDS.filter((id) => numbers[id]).map((id) => `${numbers[id]} ${resultInfo(id).label.toLowerCase()}`).join(", ");
    return { text: text || "No result" };
  }
  const result = ["missed", "false_alarm", "as_expected"].find((id) => numbers[id]);
  const state = ["detected", "failed", "not_covered", "passed"].find((id) => numbers[id]);
  return { state, partial: entry.incomplete.includes(vendorId), other: entry.something_else.includes(vendorId), result: state === "not_covered" ? state : result };
}

function resultCell(entry, vendorId) {
  const { text, state, partial, other, result } = historyResult(entry, vendorId);
  if (text) return el("span", { class: entry.inputs > 1 ? "history__counts" : "muted" }, text);
  const said = reportedInfo({ state }, partial);
  const info = result && resultInfo(result);
  return el("div", { class: "history__cell" }, pill(said.label, said), info && el("span", { class: `history__result tone-${info.tone}` }, info.label),
    other && el("span", { class: "muted small" }, "Detected something else"));
}

function inputCell(entry) {
  const { title, prompt, expect } = entry.first;
  if (entry.inputs > 1) return el("span", { class: "history__input" }, `Library: ${plural(entry.inputs, "scenario")}`, entry.saved < entry.inputs && el("span", { class: "muted small" }, `${entry.saved} saved`));
  return el("span", { class: "history__input" }, title || shorten(prompt, 90), expect && el("span", { class: "muted small" }, `Expected: ${EXPECTED[expect].toLowerCase()}`));
}

/** @param {{onOpen: (id: string) => void, onCleared: () => void}} options */
export function createHistory({ onOpen, onCleared }) {
  const clear = qs("#clear");
  let page = 1;
  let runs = 0;
  let running = false;

  const table = createDataTable({
    caption: "Earlier comparisons",
    rowKey: (entry) => entry.id,
    onOpen: (entry) => onOpen(entry.id),
    empty: { title: "No comparison yet", text: "Compare a text or run the library. The result is kept here." },
    columns: [
      { key: "started_at", label: "Time", size: "fit", render: (entry) => formatWhen(entry.started_at) },
      { key: "input", label: "Input", size: "wide", opens: true, render: inputCell },
      ...COLUMNS.map(([id, label]) => ({ key: id, label, render: (entry) => el("div", {}, el("span", { class: "history__vendor" }, label), resultCell(entry, id)) })),
    ],
  });
  const pages = createPagination({ onPage: (next) => { page = next; load(); } });
  pages.element.hidden = true; // until there is more than one page
  qs("#history-table").append(table.element, pages.element);

  const load = latestOnly(async (signal) => {
    table.setLoading();
    try {
      const data = await api.get("/api/benchmark/runs", { params: { page, per_page: PER_PAGE }, signal });
      if (page > data.total_pages) {
        page = data.total_pages;
        return load();
      }
      runs = data.runs;
      table.setRows(data.jobs);
      pages.update({ page, totalPages: data.total_pages, text: plural(data.total, "comparison") });
      pages.element.hidden = data.total <= PER_PAGE;
      update();
      return data;
    } catch (error) {
      if (signal.aborted) throw error;
      pages.element.hidden = true;
      clear.hidden = true;
      table.setError(messageOf(error), load);
      return null;
    }
  });
  const update = () => {
    clear.hidden = !runs;
    clear.disabled = running;
    clear.textContent = `Clear ${plural(runs, "benchmark run")}`;
  };

  clear.addEventListener("click", async () => {
    const sure = await confirmDialog({
      title: "Clear the benchmark runs?",
      message: el("div", { class: "stack stack--tight" },
        el("p", {}, `This deletes ${plural(runs, "benchmark run")} from Logs. It cannot be undone.`),
        el("p", { class: "muted" }, "Playground and Gateway Mode runs stay.")),
      confirmLabel: `Delete ${plural(runs, "run")}`,
    });
    if (!sure) return;
    try {
      const { deleted } = await api.post("/api/benchmark/clear");
      if (!deleted) toast("There were no benchmark runs to delete.");
      else toast(`${plural(deleted, "benchmark run")} deleted. Playground and Gateway Mode runs are still there.`, "success");
      page = 1;
      onCleared();
    } catch (error) {
      if (!isSignedOut(error)) toast(messageOf(error), "error");
    }
    load();
  });

  return {
    load,
    setRunning(on) {
      running = on;
      update();
    },
  };
}
