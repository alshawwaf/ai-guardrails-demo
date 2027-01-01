// A plan as a list of changes: what kind, on which object, and the values before and after.

import { scrollBox } from "../../components/scroll-box.js";
import { callout, pill } from "../../components/status.js";
import { el } from "../../core/dom.js";
import { plural } from "../../core/format.js";
import { planGroups, settingName, settingRows, settingValue, stepSubject } from "./planwords.js";
import { changeKind } from "./words.js";

const TONES = { add: "ok", update: "warn", set: "warn", delete: "bad", script: "warn", manual: "info", publish: "info", install: "info" };

function valueTable(heads, rows) {
  return scrollBox(heads.join(", "), el("table", { class: "table" },
    el("thead", {}, el("tr", {}, heads.map((head) => el("th", { scope: "col" }, head)))),
    el("tbody", {}, rows.map(([name, ...values]) => el("tr", {}, el("th", { scope: "row" }, name),
      values.map((value, index) => el("td", {}, index === values.length - 1 ? el("strong", {}, value) : value)))))), { class: "gw-values" });
}

const written = (title, step) => {
  const rows = settingRows(step.display_payload);
  return rows.length > 0 && el("details", { class: "gw-more" }, el("summary", {}, `Show the ${plural(rows.length, "setting")}`), valueTable(["Setting", title], rows));
};

function details(step, kind) {
  const changes = (step.changes || []).map((change) => [settingName(change.setting), ...[change.before, change.after].map(settingValue)]);
  switch (kind) {
    case "manual":
      return (step.manual_steps || []).length > 0 && el("ol", {}, step.manual_steps.map((line) => el("li", {}, line)));
    case "none":
      return el("p", { class: "muted" }, "Already in place. Nothing is written.");
    case "add":
      return [el("p", { class: "muted" }, "Now: this object does not exist."), written("After", step)];
    default:
      if (changes.length) return valueTable(["Setting", "Now", "After"], changes);
      return kind === "update" && [
        el("p", { class: "muted" }, step.taken_over ? "Now: this object exists. It was made with AI Guard, but this server has no record of it." : "Now: this object exists. AI Guard created it earlier."),
        written("After", step)];
  }
}

function changeItem(step) {
  const kind = changeKind(step);
  const subject = stepSubject(step);
  return el("li", { class: "gw-change", dataset: { kind: kind.id } },
    pill(kind.label, { tone: TONES[kind.id] || "neutral" }),
    el("div", { class: "gw-change__body" },
      subject && el("p", { class: "gw-change__title" }, el("span", { class: "muted" }, `${subject.type} `), el("strong", {}, subject.name)),
      el("p", { class: subject ? null : "gw-change__title" }, step.describe || step.id),
      details(step, kind.id)));
}

/** Every step of a plan, in the order in which they run, under the place where each happens. */
export function changeList(plan) {
  return el("div", { class: "gw-plan" }, planGroups(plan).map((group) => el("section", { class: "gw-plan__group" },
    el("h3", { class: "gw-plan__where" }, group.title), el("ol", { class: "gw-changes" }, group.steps.map(changeItem)))));
}

export const planWarnings = (plan) => (plan.warnings || []).map((warning) => callout("warn", null, el("p", {}, warning)));

/** Where a change goes: the server it is written on, the package and the gateway. */
export function targetStrip({ server, domain, package: policyPackage, gateway }) {
  const places = [["Management server", [server, domain].filter(Boolean).join(", ")], ["Policy package", policyPackage], ["Gateway", gateway]];
  return el("dl", { class: "gw-target" }, places.filter(([, value]) => value).map(([name, value]) => el("div", {}, el("dt", {}, name), el("dd", {}, value))));
}

/** The exact calls to the Management API, closed at first. */
export function apiCalls(plan) {
  const calls = plan.api_calls || [];
  if (!calls.length) return el("p", { class: "small muted" }, "The plan makes no calls to the Management API.");
  return el("details", { class: "gw-more" }, el("summary", {}, `Show the ${plural(calls.length, "API call")}`),
    calls.map((call) => el("div", { class: "gw-call" }, el("p", { class: "mono small" }, `POST /web_api/${call.command}`),
      el("pre", { class: "gw-code" }, JSON.stringify(call.payload || {}, null, 2)))));
}
