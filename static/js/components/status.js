// Verdict badge, verdict panel, pills, detector tags and callouts.

import { el } from "../core/dom.js";
import { detectorInfo } from "../domain/detectors.js";
import { splitDetail } from "../domain/messages.js";
import { verdictInfo } from "../domain/verdicts.js";
import { icon } from "./icons.js";

const TONES = ["ok", "bad", "warn", "info", "neutral"];
const toneClass = (tone) => `tone-${TONES.includes(tone) ? tone : "neutral"}`;

/** A small status: icon and word. */
export function pill(text, { tone = "neutral", icon: name = null, failed = false } = {}) {
  return el("span", { class: `pill ${toneClass(tone)}${failed ? " pill--failed" : ""}` }, name && icon(name), text);
}

/** The badge for lists and tables. `verdict` is the value the server sent. */
export function verdictBadge(verdict) {
  const info = verdictInfo(verdict);
  const badge = pill(info.label, info);
  badge.dataset.verdict = info.id;
  return badge;
}

/**
 * The large verdict of a run.
 * @param {string} verdict
 * @param {{text?: string|Node|Array}} [options] the sentence under the word; each verdict has a default
 */
export function verdictPanel(verdict, { text } = {}) {
  const info = verdictInfo(verdict);
  return messagePanel({ tone: info.tone, icon: info.icon, title: info.label, text: text ?? info.text, failed: info.failed, verdict: info.id });
}

/** The same panel for a result that is not one of the seven verdicts (Gateway Mode). */
export function messagePanel({ tone, icon: name, title, text, failed = false, verdict = null }) {
  return el("div", { class: `verdict ${toneClass(tone)}${failed ? " verdict--failed" : ""}`, role: "status", dataset: verdict ? { verdict } : {} },
    el("div", { class: "verdict__icon" }, icon(name)),
    el("div", {}, el("p", { class: "verdict__word" }, title), text && el("p", { class: "verdict__text" }, text)));
}

export function detectorTag(type) {
  const info = detectorInfo(type);
  return el("span", { class: "tag", title: info.label === info.type ? null : info.type, dataset: { family: info.family } }, info.label);
}

/** A line must not break inside the name of a model: "gpt-" at its end reads like another one. */
export const wholeNames = (text) => text.split(/(\S+-\S+)/).map((part, index) => (index % 2 && part.length < 30 ? el("span", { class: "whole" }, part) : part));

/** The reason of a failure for everybody, with the text of a library behind a click. */
export function failureText(message, props = {}) {
  const { reason, detail } = splitDetail(message);
  return [el("p", props, reason),
    detail && el("details", { class: "more" }, el("summary", {}, "Details"), el("code", { class: "failure__detail" }, detail))];
}

const CALLOUT_ICON = { ok: "check", bad: "error", warn: "alert", info: "info", neutral: "info" };

/** A message inside the page. Errors interrupt the screen reader, the others wait. */
export function callout(tone, title, ...body) {
  return el("div", { class: `callout ${toneClass(tone)}`, role: tone === "bad" ? "alert" : "status" },
    icon(CALLOUT_ICON[tone] || "info"),
    el("div", { class: "callout__body" }, title && el("p", { class: "callout__title" }, title), body));
}
