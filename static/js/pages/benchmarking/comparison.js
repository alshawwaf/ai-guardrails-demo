// One input, one line per vendor: what it reported, how that compares with what was expected,
// its own evidence, and its time. Lines are updated in place while the scans run, so an open
// line stays open and the keyboard focus stays where it is.

import { icon } from "../../components/icons.js";
import { pill } from "../../components/status.js";
import { api, messageOf } from "../../core/api.js";
import { el, setBusy, uniqueId } from "../../core/dom.js";
import { formatMs, plural } from "../../core/format.js";
import { explain, failedChecks, isDone, isPartial, reportedInfo, resultId, resultInfo, sortChecks } from "./results.js";
import { checkTag } from "./tags.js";

const CHECK = {
  detected: { label: "Detected", tone: "bad", icon: "alert" },
  failed: { label: "Did not run", tone: "warn", icon: "error", failed: true },
  clear: { label: "Nothing found", icon: "search" },
};
const COLUMNS = ["Vendor", "Reported", "Result", "Evidence of the vendor", "Time"];

/**
 * @param {{job: object, item: object, vendors: object}} options vendors: for names of threat kinds
 * @returns {{element: HTMLElement, update: (job: object, item: object) => void}}
 */
export function createComparison({ job, item, vendors }) {
  const judged = Boolean(item.expect);
  const columns = COLUMNS.filter((name) => judged || name !== "Result");
  const lines = job.vendors.map((vendor) => createLine(vendor, { judged, vendors, columns: columns.length + 1 }));
  const table = el("table", { class: `table compare${judged ? "" : " compare--plain"}`, role: "table" },
    el("caption", { class: "sr-only" }, "Answer of each vendor"),
    el("thead", { role: "rowgroup" }, el("tr", { role: "row" }, columns.map((name) => el("th", { scope: "col", role: "columnheader", class: name === "Time" ? "is-num" : null }, name)),
      el("th", { scope: "col", role: "columnheader" }, el("span", { class: "sr-only" }, "Details")))),
    lines.map((line) => line.element));
  const update = (nextJob, nextItem) => lines.forEach((line) => line.update(nextItem.results[line.id], nextItem));
  update(job, item);
  return { element: el("div", { class: "compare-wrap" }, table), update };
}

function createLine(vendor, { judged, vendors, columns }) {
  const cell = (name, cls) => el("td", { role: "cell", class: `compare__${name}${cls ? ` ${cls}` : ""}` });
  const activity = el("span", { class: "compare__sub" });
  const name = el("th", { scope: "row", role: "rowheader", class: "compare__vendor" }, vendor.name, activity);
  const reported = cell("reported");
  const result = cell("result");
  const evidence = cell("evidence");
  const time = cell("time", "is-num");
  const open = cell("open");
  const detailsId = uniqueId("details");
  const details = el("td", { role: "cell", colspan: columns });
  const more = el("tr", { role: "row", class: "compare__more", id: detailsId, hidden: true }, details);
  const line = el("tr", { role: "row", class: "compare__line" }, name, reported, judged && result, evidence, time, open);
  let shown = null;

  const toggle = el("button", { class: "btn btn--ghost btn--sm compare__toggle", type: "button", "aria-expanded": "false", "aria-controls": detailsId, onclick: () => {
    more.hidden = !more.hidden;
    toggle.setAttribute("aria-expanded", String(!more.hidden));
  } }, "All checks", el("span", { class: "sr-only" }, ` of ${vendor.name}`), icon("chevron"));

  const element = el("tbody", { role: "rowgroup", class: "compare__row", dataset: { vendor: vendor.id } }, line, more);

  const showNotSetUp = () => {
    element.dataset.state = "not_set_up";
    const where = vendors.get(vendor.id);
    reported.append(pill("Not set up", reportedInfo({ state: "not_set_up" })));
    evidence.append(el("span", { class: "muted" }, `${vendor.reason}. `), where?.setup === "models" || !where || where.ready ? "" : el("a", { href: `/settings#${where.setup}` }, "Open Settings"));
    time.textContent = "–";
  };
  const showRow = (row, item) => {
    element.dataset.state = row.state;
    const look = reportedInfo(row);
    const said = pill(look.label, look);
    if (row.state === "running") said.querySelector(".icon").replaceWith(el("span", { class: "spinner spinner--pill", "aria-hidden": "true" }));
    reported.replaceChildren(said);
    if (row.mode === "detect" && row.state === "detected") reported.append(el("span", { class: "compare__sub" }, "Reported only: the project is in Detect mode."));
    evidence.replaceChildren();
    result.replaceChildren();
    if (!isDone(row)) return;
    const id = resultId(row);
    const sentence = explain(row, item, vendors.kindName(item.kind));
    if (judged && row.state !== "failed") {
      const info = resultInfo(id);
      result.append(pill(info.label, info), sentence ? el("span", { class: "compare__sub" }, sentence) : "");
    } else if (judged) result.append(el("span", { class: "muted" }, "No result"));
    evidence.append(...evidenceOf(row, vendor));
    if (row.checks.length) {
      details.replaceChildren(checksOf(row, vendor, item, vendors));
      if (!toggle.isConnected) open.append(toggle); // putting it in again would take the focus away
    }
  };

  return {
    id: vendor.id,
    element,
    update(row, item) {
      if (vendor.state === "not_set_up" || !row) {
        if (shown !== "not_set_up") showNotSetUp();
        shown = "not_set_up";
        return;
      }
      const key = `${row.state}|${row.outcome}|${item.run_id}`;
      if (key !== shown) showRow(row, item);
      shown = key;
      activity.textContent = row.state === "running" ? row.activity || "" : "";
      time.replaceChildren(row.state === "running" ? formatMs(Math.floor(row.waited_ms / 1000) * 1000 || row.waited_ms) : formatMs(row.ms));
      if (row.load_ms >= 100) time.append(el("span", { class: "compare__sub" }, `and ${formatMs(row.load_ms)} to load its models`));
    },
  };
}

/** What was found, with the value the vendor gave, or why there is nothing. */
function evidenceOf(row, vendor) {
  const found = row.checks.filter((check) => check.state === "detected");
  const failed = failedChecks(row);
  const out = [];
  if (found.length) {
    out.push(el("ul", { class: "findings" }, found.map((check) => el("li", {},
      checkTag(vendor.id, check.name),
      el("span", { class: "findings__value" }, check.evidence)))));
  } else if (row.detections?.length) out.push(el("ul", { class: "findings" }, row.detections.map((name) => el("li", {}, checkTag(vendor.id, name)))));
  else if (row.state === "detected") out.push("It reported a threat without naming a check.");
  if (failed.length && isPartial(row)) {
    out.push(el("p", { class: "compare__warn tone-warn" }, icon("alert"), el("span", {}, `${plural(failed.length, "check")} of ${row.checks.length} did not run. ${failed.map((check) => check.evidence).join(". ")}`)));
  } else if (row.state === "failed") out.push(el("span", {}, row.error || "The vendor gave no answer."));
  else if (!found.length && row.state !== "detected") out.push(el("span", { class: "muted" }, row.checks.length ? `${plural(row.checks.length, "check")} ran` : "No check is recorded"));
  return out;
}

/** Everything the vendor answered: each check in its own unit, and what it did not look for. */
function checksOf(row, vendor, item, vendors) {
  const raw = el("div");
  const notLooked = Object.entries(row.coverage).filter(([, state]) => ["off", "not_covered"].includes(state));
  const names = (state) => notLooked.filter(([, s]) => s === state).map(([id]) => vendors.kindName(id).toLowerCase()).filter(Boolean).join(", ");
  // A text without tools says nothing about the checks for tools.
  const off = names("off");
  const none = names("not_covered");
  return el("div", { class: "checks" },
    el("dl", { class: "checks__how" }, [["Evidence", vendor.scale], ["Counts as detected", vendor.counts], ["What it got", vendor.reads]].map(([name, text]) => el("div", {}, el("dt", {}, name), el("dd", {}, text)))),
    el("ul", { class: "checks__list" }, sortChecks(row.checks).map((check) => {
      const look = CHECK[check.state] || { label: "Unknown", tone: "warn", icon: "help" };
      return el("li", { dataset: { state: check.state } }, el("span", { class: "checks__name" }, check.name), pill(look.label, look), el("span", { class: "checks__value mono" }, check.evidence));
    })),
    off && el("p", { class: "small" }, el("strong", {}, "No answer about: "), off, ". The check is off, or the input has nothing for it, such as tools."),
    none && el("p", { class: "small" }, el("strong", {}, "Not compared: "), none, ". This app uses no check of this vendor for these."),
    item.run_id && el("div", {}, el("button", { class: "btn btn--sm", type: "button", onclick: (event) => showRaw(event.currentTarget, raw, item.run_id, vendor.id) }, "Show the raw answer")),
    raw);
}

async function showRaw(button, place, runId, vendorId) {
  if (!setBusy(button, true)) return;
  try {
    const run = await api.get(`/api/runs/${encodeURIComponent(runId)}`);
    const found = (run.result.results || []).find((result) => result.vendor_id === vendorId) || {};
    place.replaceChildren(el("pre", { class: "code", tabindex: "0", "aria-label": "Raw answer" }, JSON.stringify(found.raw_response ?? found.breakdown ?? found, null, 2)));
    button.remove();
    place.firstElementChild.focus();
  } catch (error) {
    place.replaceChildren(el("p", { class: "field__error", role: "alert" }, messageOf(error)));
  } finally {
    setBusy(button, false);
  }
}
