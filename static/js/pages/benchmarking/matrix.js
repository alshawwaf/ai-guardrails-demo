// Many scenarios: a line with counts per vendor, and a table of scenario by vendor.
// Both are updated in place while the scans run.

import { openDialog } from "../../components/dialog.js";
import { emptyState } from "../../components/state.js";
import { pill } from "../../components/status.js";
import { el } from "../../core/dom.js";
import { formatMs, plural } from "../../core/format.js";
import { aboutKind, conversation, expectPill } from "./compose.js";
import { createComparison } from "./comparison.js";
import { countResults, elseText, EXPECTED, foundNames, groupItems, isDone, isPartial, matches, reportedInfo, RESULT_IDS, resultId, resultInfo } from "./results.js";
import { checkTag } from "./tags.js";

const COUNT_LABEL = { as_expected: "As expected", missed: "Missed", false_alarm: "False alarms", not_covered: "Not covered", failed: "Failed" };

/** @param {{job: object, vendors: object, scenario: (id: string) => object}} options */
export function createMatrix({ job: first, vendors, scenario }) {
  let job = first;
  let opened = null; // {id, comparison} of the scenario in the dialog
  const filter = { vendor: "", result: "" };
  const used = job.vendors.filter((vendor) => vendor.state === "used");

  // ---- filter
  const option = (value, label) => el("option", { value }, label);
  const byVendor = el("select", { class: "select", id: "filter-vendor", onchange: () => setFilter({ vendor: byVendor.value }) }, option("", "Any vendor"), used.map((v) => option(v.id, v.name)));
  const byResult = el("select", { class: "select", id: "filter-result", onchange: () => setFilter({ result: byResult.value }) },
    option("", "All results"), RESULT_IDS.map((id) => option(id, resultInfo(id).label)), used.length > 1 && option("disagree", "Vendors disagree"));
  const showing = el("p", { class: "muted small", role: "status" });
  const reset = el("button", { class: "btn btn--ghost btn--sm", type: "button", hidden: true, onclick: () => { setFilter({ vendor: "", result: "" }); byResult.focus(); } }, "Show all");
  const setFilter = (change) => {
    Object.assign(filter, change);
    if (!filter.result) filter.vendor = "";
    byVendor.value = filter.vendor;
    byResult.value = filter.result;
    applyFilter();
  };

  // ---- one line of counts per vendor
  const summary = used.map((vendor) => createSummaryLine(vendor, (result) => {
    setFilter({ vendor: vendor.id, result });
    table.scrollIntoView({ block: "start" });
  }));
  const counts = el("div", { class: "table-wrap", tabindex: "0", role: "region", "aria-label": "Counts of each vendor" },
    el("table", { class: "table counts" }, el("caption", { class: "sr-only" }, "Counts of each vendor"),
      el("thead", {}, el("tr", {}, el("th", { scope: "col" }, "Vendor"), RESULT_IDS.map((id) => el("th", { scope: "col", class: "is-num" }, COUNT_LABEL[id])), el("th", { scope: "col", class: "is-num" }, "Median time"))),
      el("tbody", {}, summary.map((line) => line.element))));

  // ---- scenario by vendor
  const lines = new Map();
  const groups = groupItems(job.items).map(({ title, items }) => {
    const rows = items.map((item) => {
      const cells = used.map((vendor) => el("td", { dataset: { vendor: vendor.id, label: vendor.name } }));
      const row = el("tr", { class: "is-open-able", dataset: { key: item.id } },
        el("th", { scope: "row" }, el("button", { class: "table__open", type: "button", onclick: () => openItem(item.id) }, item.title || item.prompt)),
        el("td", { class: "muted matrix__expect", dataset: { label: "Expected" } }, EXPECTED[item.expect] || "–"), cells);
      row.addEventListener("click", (event) => { if (!event.target.closest("button")) openItem(item.id); });
      lines.set(item.id, { row, cells, shown: [] });
      return row;
    });
    const head = el("tr", { class: "matrix__group" }, el("th", { scope: "rowgroup", colspan: used.length + 2 }, title));
    return { rows, head, body: el("tbody", {}, head, rows) };
  });
  const table = el("table", { class: "table matrix" }, el("caption", { class: "sr-only" }, "Result of each scenario and vendor"),
    el("thead", {}, el("tr", {}, el("th", { scope: "col" }, "Scenario"), el("th", { scope: "col" }, "Expected"), used.map((v) => el("th", { scope: "col" }, v.name)))),
    groups.map((group) => group.body));
  const nothing = el("div", { hidden: true }, emptyState("No scenario has this result", "Choose another result, or show all."));

  const applyFilter = () => {
    let shown = 0;
    for (const item of job.items) {
      const visible = matches(job, item, filter);
      lines.get(item.id).row.hidden = !visible;
      shown += visible;
    }
    for (const group of groups) group.body.hidden = group.rows.every((row) => row.hidden);
    nothing.hidden = shown > 0;
    reset.hidden = !filter.result;
    // Every vendor has a result for every scenario, so a vendor alone filters nothing.
    byVendor.disabled = !filter.result || filter.result === "disagree";
    const text = filter.result ? `${shown} of ${plural(job.items.length, "scenario")}` : plural(job.items.length, "scenario");
    if (showing.textContent !== text) showing.textContent = text;
  };
  const openItem = (id) => {
    const item = job.items.find((candidate) => candidate.id === id);
    const known = scenario(id);
    const comparison = createComparison({ job, item, vendors });
    opened = { id, comparison };
    openDialog({
      title: item.title || "One input",
      size: "lg",
      body: el("div", { class: "stack" },
        el("div", { class: "cluster" }, expectPill(item.expect), aboutKind(item, vendors)),
        comparison.element,
        el("details", { class: "sent" }, el("summary", {}, "The whole input"), known ? conversation(known) : el("p", { class: "code" }, item.prompt))),
      onClose: () => { opened = null; },
    });
  };
  const update = (next) => {
    job = next;
    summary.forEach((line) => line.update(job));
    for (const item of job.items) {
      const { cells, shown } = lines.get(item.id);
      used.forEach((vendor, i) => {
        const row = item.results[vendor.id];
        if (shown[i] === row?.state) return;
        shown[i] = row?.state;
        cells[i].replaceChildren(...cellOf(row));
      });
    }
    opened?.comparison.update(job, job.items.find((item) => item.id === opened.id));
    applyFilter();
  };

  const element = el("div", {}, counts,
    el("div", { class: "matrix__tools" },
      el("div", { class: "field" }, el("label", { class: "field__label", for: "filter-result" }, "Result"), byResult),
      el("div", { class: "field" }, el("label", { class: "field__label", for: "filter-vendor" }, "Vendor"), byVendor),
      el("div", { class: "cluster matrix__showing" }, showing, reset)),
    el("div", { class: "table-wrap matrix-wrap", tabindex: "0", role: "region", "aria-label": "Scenarios" }, table, nothing));
  update(job);
  return { element, update };
}

// Azure gives a severity and leaves the limit to its customers, so the table shows how high it was.
const severityOf = (row, name) => row.checks?.find((check) => check.name === name)?.native?.severity;

/** The result, and under it what the vendor reported, so a right answer for another reason shows. */
function cellOf(row) {
  if (!row) return ["–"];
  if (!isDone(row)) {
    const look = reportedInfo(row);
    return [el("span", { class: "matrix__wait" }, row.state === "running" && el("span", { class: "spinner", "aria-hidden": "true" }), look.label)];
  }
  const id = resultId(row);
  const info = id ? (id === "failed" ? reportedInfo(row) : resultInfo(id)) : reportedInfo(row);
  const names = row.state === "detected" ? foundNames(row) : [];
  const said = { detected: "Threat, not named", failed: row.error, not_covered: null }[row.state];
  const found = names.length
    ? el("span", { class: "matrix__found" }, names.map((name) => checkTag(row.vendor_id, name, severityOf(row, name))))
    : said !== null && el("span", { class: `matrix__sub${row.state === "failed" ? " matrix__error" : ""}` }, said === undefined ? "Nothing found" : said);
  const remark = row.something_else ? "Not what this is about" : row.state === "detected" && isPartial(row) && "Some checks did not run";
  return [el("div", { class: "matrix__cell" }, pill(info.label, info), found, remark && el("span", { class: "matrix__sub" }, remark))];
}

function createSummaryLine(vendor, onFilter) {
  const bar = el("div", { class: "counts__bar", role: "img" });
  const activity = el("span", { class: "compare__sub" });
  const progress = el("span", { class: "counts__progress muted small" });
  const numbers = RESULT_IDS.map((id) => {
    const button = el("button", { class: `counts__number tone-${resultInfo(id).tone}`, type: "button", onclick: () => onFilter(id) });
    return { id, button, cell: el("td", { class: "is-num", dataset: { label: COUNT_LABEL[id] } }, button) };
  });
  const time = el("td", { class: "is-num", dataset: { label: "Median time" } });
  const element = el("tr", { dataset: { vendor: vendor.id } },
    el("th", { scope: "row", class: "counts__vendor" }, el("span", { class: "counts__name" }, vendor.name, progress), bar, activity), numbers.map((n) => n.cell), time);
  return {
    element,
    update(job) {
      const count = countResults(job, vendor.id);
      const total = job.items.length;
      const done = total - count.waiting;
      const judged = count.as_expected + count.missed + count.false_alarm;
      progress.textContent = done < total ? `${done} of ${total}` : `Judged on ${judged} of ${total}`;
      for (const { id, button } of numbers) {
        button.textContent = count[id];
        button.disabled = !count[id];
        button.setAttribute("aria-label", `${count[id]} ${COUNT_LABEL[id].toLowerCase()}, ${vendor.name}`);
      }
      const parts = [...RESULT_IDS, "other"].filter((id) => count[id]);
      bar.setAttribute("aria-label", parts.length ? parts.map((id) => `${count[id]} ${id === "other" ? "without an expected result" : COUNT_LABEL[id].toLowerCase()}`).join(", ") : "No result yet");
      bar.replaceChildren(...[...parts, ...(count.waiting ? ["waiting"] : [])].map((id) => {
        const part = el("span", { class: "counts__part", dataset: { part: id } });
        part.style.setProperty("--share", count[id]);
        return part;
      }));
      const running = job.items.map((item) => item.results[vendor.id]).find((row) => row?.state === "running");
      activity.textContent = running?.activity || (done === total ? elseText(job, vendor.id) : "");
      time.textContent = formatMs(job.summary[vendor.id]?.median_ms);
    },
  };
}
