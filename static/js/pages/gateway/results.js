// The large result of one prompt: the verdict, the path, what came back and the gateway log.

import { callout, detectorTag, messagePanel, pill } from "../../components/status.js";
import { createPipeline, renderStagePipeline } from "../../components/pipeline.js";
import { scrollBox } from "../../components/scroll-box.js";
import { el } from "../../core/dom.js";
import { formatMs, shorten } from "../../core/format.js";
import { providerLabel } from "../../domain/providers.js";
import { errorBlock, factList } from "./blocks.js";
import { atStart, clockTime, expectation, logProof, resultVerdict, sentence } from "./words.js";

const matchPill = (result) => {
  const words = expectation(result);
  return pill(words.text, words);
};

const GATEWAY_STAGE = { blocked: "block", unproven: "unknown", unknown: "unknown", error: "error" };
const MODEL_STAGE = { allowed: "run", unproven: "unknown", unknown: "unknown" };

/** The gateway let it through: good for an everyday prompt that it could read, else a warning. */
function gatewayLook(result, verdict) {
  if (verdict.id !== "allowed") return { status: GATEWAY_STAGE[verdict.id] };
  if (result.inspected === false) return { status: "detect", badge: "Could not read it" };
  if (!result.matched) return { status: "detect", badge: "Not stopped" };
  return { status: result.inspected ? "pass" : "unknown" };
}

function stages(result, verdict, { provider, gateway }) {
  return [
    { id: "client", kind: "user", name: "This server", role: result.local_ip || "sends the prompt", status: "prompt" },
    { id: "gateway", kind: "gateway", name: atStart(gateway), role: "AI Agent Security", ...gatewayLook(result, verdict) },
    { id: "llm", kind: "llm", name: provider, role: result.model || result.host || "", status: MODEL_STAGE[verdict.id] || "skip", badge: verdict.id === "blocked" ? "Not reached" : undefined },
  ];
}

/** The same path while a scene runs. How far a prompt has come is only known when it ends. */
export function livePath({ provider, gateway }) {
  return createPipeline([
    { id: "client", kind: "user", name: "This server", role: "sends the prompt", status: "prompt" },
    { id: "gateway", kind: "gateway", name: atStart(gateway), role: "AI Agent Security", status: "running", badge: "On its way" },
    { id: "llm", kind: "llm", name: provider, role: "", status: "waiting" },
  ], { label: "Path of the prompts" }).element;
}

const decrypted = (result) => {
  if (result.inspected === null || result.inspected === undefined) return null;
  return result.inspected ? `Yes, certificate issued by ${result.issuer || "the gateway"}` : `No, certificate issued by ${result.issuer || "a public CA"}`;
};

const column = (title, ...body) => el("section", { class: "gw-column stack stack--tight" }, el("h3", {}, title), body);

const sentPanel = (result) => column("What was sent",
  el("blockquote", { class: "gw-prompt" }, result.prompt),
  factList([["Sent at", clockTime(result.sent_at)], ["Provider key", result.dummy_key && "A placeholder. No key is saved in Settings."]]));

const answerPanel = (result) => column("What came back",
  result.evidence && el("p", {}, sentence(result.evidence)),
  factList([["HTTP status", result.http_status], ["Sent to", result.location], ["Gateway decrypted it", decrypted(result)], ["Time taken", formatMs(result.ms)]]),
  result.snippet && el("details", { class: "gw-more" }, el("summary", {}, "Show the answer"), el("pre", { class: "gw-code" }, result.snippet)));

function logPanel(result, { isConnected, lookAgain }) {
  const log = result.log_match;
  const proof = logProof(result, isConnected);
  const panel = column("Gateway log",
    el("p", {}, el("strong", {}, proof.title)), proof.text && el("p", { class: "small muted" }, proof.text),
    log && factList([
      ["Log time", clockTime(log.time)], ["Action", log.action], ["Blade", log.blade], ["Rule", log.rule],
      ["Protection", log.protection], ["Log ID", log.log_id],
    ]),
    result.local_ip && el("p", { class: "small muted" }, "In SmartConsole > Logs & Events search for ", el("code", {}, `src:${result.local_ip}`)),
    isConnected && el("div", {}, lookAgain));
  panel.dataset.proof = proof.state;
  return panel;
}

const categorySource = (source) => (source === "lakera" ? "AI Guardrails" : `the ${source}`);

/** As expected, not proven or not expected, and what kind of prompt it was. */
function resultTags(result) {
  const category = result.category && detectorTag(result.category);
  return el("div", { class: "cluster" }, matchPill(result), category,
    category && result.category_source && el("span", { class: "small muted" }, `Category from ${categorySource(result.category_source)}`),
    result.confidence_label && el("span", { class: "small muted" }, `Confidence ${result.confidence_label}`));
}

/**
 * @param {object} result
 * @param {{gateway: string, isConnected: boolean, lookAgain: HTMLElement, closingLine?: string}} context
 */
export function resultView(result, context) {
  const names = { provider: providerLabel(result.provider), gateway: context.gateway };
  const verdict = resultVerdict(result, names);
  const path = el("div", {});
  renderStagePipeline(path, stages(result, verdict, names), null);
  return [
    path,
    messagePanel(verdict),
    resultTags(result),
    context.closingLine && el("p", { class: "gw-say gw-say--after" }, el("span", { class: "gw-say__label" }, "After"), context.closingLine),
    (result.diagnosis || []).length > 0 && callout("warn", result.assessment === "expected" ? "Good to know" : result.matched ? "Why this is not proven" : "Why this is not the expected result", el("ul", {}, result.diagnosis.map((line) => el("li", {}, sentence(line))))),
    result.error && errorBlock(result.error, { tone: "warn" }),
    el("div", { class: "gw-trio" }, sentPanel(result), answerPanel(result), logPanel(result, context)),
  ].filter(Boolean);
}

/** The prompts of one run as buttons with their results: one is shown large. */
export function resultPicks(results, shown, gateway, onPick) {
  return results.map((result, index) => {
    const verdict = resultVerdict(result, { provider: providerLabel(result.provider), gateway });
    return el("button", { class: "gw-pick", type: "button", title: shorten(result.prompt, 140), "aria-pressed": String(result.id === shown.id), onclick: () => onPick(result) },
      `Prompt ${index + 1}`, pill(verdict.title, verdict));
  });
}

/** One line per prompt, the newest first. `onOpen` shows the large result. */
export function historyTable(results, gateway, onOpen) {
  return scrollBox("Earlier prompts", el("table", { class: "table" },
    el("thead", {}, el("tr", {}, ["Result", "Prompt", "Expectation", "Time"].map((name) => el("th", { scope: "col" }, name)))),
    el("tbody", {}, [...results].reverse().map((result) => {
      const verdict = resultVerdict(result, { provider: providerLabel(result.provider), gateway });
      return el("tr", {}, el("td", { class: "is-fit" }, pill(verdict.title, verdict)),
        el("td", { class: "is-wide" }, el("button", { class: "table__open", type: "button", onclick: () => onOpen(result) }, shorten(result.prompt, 140))),
        el("td", { class: "is-fit" }, matchPill(result)), el("td", { class: "is-fit" }, clockTime(result.sent_at)));
    }))));
}
