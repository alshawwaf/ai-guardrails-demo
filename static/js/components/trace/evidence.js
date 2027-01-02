// The evidence of the scans: every detector that ran, what it says and how sure it is.

import { el, uniqueId } from "../../core/dom.js";
import { formatMs, plural } from "../../core/format.js";
import { detectorInfo } from "../../domain/detectors.js";
import { icon } from "../icons.js";
import { scrollBox } from "../scroll-box.js";
import { detectorTag, pill } from "../status.js";
import { hitsOf, levelWords, placeName, scanTitle } from "./words.js";

function table(detectors, caption) {
  const head = ["Detector", "Result", "Confidence", "Where"];
  return scrollBox(caption, el("table", { class: "table table--evidence" },
    el("caption", { class: "sr-only" }, caption),
    el("thead", {}, el("tr", {}, head.map((name) => el("th", { scope: "col" }, name)))),
    el("tbody", {}, detectors.map((detector) => el("tr", {},
      el("td", {}, detectorTag(detector.type)),
      el("td", {}, el("span", { class: detector.detected ? "found" : "muted" }, detector.detected && icon("alert"), detector.detected ? "Found" : "Nothing")),
      el("td", {}, detector.detected ? levelWords(detector.level) : el("span", { class: "muted" }, levelWords(detector.level))),
      el("td", {}, placeName(detector.target)))))));
}

/** The checks that found nothing in one sentence per place: "13 checks found nothing. Prompt: Hate, Violence." */
function cleanWords(clean) {
  const places = new Map();
  for (const { target, type } of clean) {
    if (!places.has(target)) places.set(target, new Set());
    places.get(target).add(detectorInfo(type).label);
  }
  return [`${plural(clean.length, "check")} found nothing.`, ...[...places].map(([target, names]) => `${placeName(target)}: ${[...names].join(", ")}.`)].join(" ");
}

function modePill(mode) {
  if (mode === "enforce") return pill("Enforce mode", { icon: "guard" });
  if (mode === "detect") return pill("Detect mode: reports only", { tone: "warn", icon: "alert" });
  return pill("Mode not named");
}

function facts(stage) {
  const policies = [...new Set(stage.detectors.map((detector) => detector.policy_id).filter(Boolean))];
  const rows = [
    ["Request ID", stage.request_uuid],
    [policies.length > 1 ? "Policies" : "Policy", policies.join(", ")],
  ].filter(([, value]) => value);
  return rows.length > 0 && el("dl", { class: "facts" }, rows.map(([name, value]) => el("div", {}, el("dt", {}, name), el("dd", { class: "mono" }, value))));
}

const NOT_RUN = {
  off: "This scan was not part of the run.",
  skip: "This scan did not run, because the run ended before it.",
  error: "This scan did not finish, so there is no evidence.",
};

function scan(stage, { action }) {
  const titleId = uniqueId("scan");
  const title = el("h4", { id: titleId }, scanTitle(stage));
  const body = (...content) => el("section", { class: "scan", "aria-labelledby": titleId }, content);
  if (Object.hasOwn(NOT_RUN, stage.status)) return body(el("div", { class: "scan__head" }, title, action?.(stage)), el("p", { class: "muted small" }, NOT_RUN[stage.status]));

  const byName = (a, b) => detectorInfo(a.type).label.localeCompare(detectorInfo(b.type).label);
  const hits = hitsOf(stage);
  const clean = stage.detectors.filter((detector) => !detector.detected).sort(byName);
  return body(
    el("div", { class: "scan__head" }, title, modePill(stage.mode), stage.ms !== null && el("span", { class: "muted small num" }, formatMs(stage.ms)), action?.(stage)),
    hits.length > 0 ? table(hits, `${scanTitle(stage)}: what was found`)
      : el("p", { class: "scan__clean" }, icon("check"), clean.length ? "No detector found anything." : "AI Guardrails did not say which detectors ran."),
    clean.length > 0 && el("details", { class: "more" },
      el("summary", {}, hits.length ? `${plural(clean.length, "check")} found nothing` : `Show the ${plural(clean.length, "check")}`),
      table(clean, `${scanTitle(stage)}: checks that found nothing`)),
    // Paper cannot be opened, so it gets the names.
    clean.length > 0 && el("p", { class: "only-print" }, cleanWords(clean)),
    facts(stage));
}

/** Both scans next to each other. `action(stage)` can add a button to the head of a scan. */
export function evidence(trace, { action = null } = {}) {
  return el("div", { class: "scans" }, trace.stages.filter((stage) => stage.kind === "guard").map((stage) => scan(stage, { action })));
}
