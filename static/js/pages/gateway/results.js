// The large result of one prompt: the verdict, the path, what came back and the gateway log.

import { callout, detectorTag, messagePanel, pill } from "../../components/status.js";
import { renderStagePipeline } from "../../components/pipeline.js";
import { el } from "../../core/dom.js";
import { formatMs, shorten } from "../../core/format.js";
import { providerLabel } from "../../domain/providers.js";
import { errorBlock, factList } from "./blocks.js";
import { clockTime, logProof, resultVerdict, sentence } from "./words.js";

const matchPill = (result) => (result.matched
  ? pill("As expected", { tone: "ok", icon: "check" })
  : pill(result.expect === "allow" ? "Expected: goes through" : "Expected: blocked", { tone: "warn", icon: "alert" }));

const GATEWAY_STAGE = { blocked: "block", unproven: "unknown", allowed: "pass", unknown: "unknown", error: "error" };
const MODEL_STAGE = { allowed: "run", unproven: "unknown", unknown: "unknown" };

function stages(result, verdict, { provider, gateway }) {
  return [
    { id: "client", kind: "user", name: "This server", role: result.local_ip || "", status: "prompt" },
    { id: "gateway", kind: "gateway", name: gateway, role: "AI Agent Security", status: GATEWAY_STAGE[verdict.id] },
    { id: "llm", kind: "llm", name: provider, role: result.model || result.host || "", status: MODEL_STAGE[verdict.id] || "skip" },
  ];
}

const decrypted = (result) => {
  if (result.inspected === null || result.inspected === undefined) return null;
  return result.inspected ? `Yes, certificate issued by ${result.issuer || "the gateway"}` : `No, certificate issued by ${result.issuer || "a public CA"}`;
};

function answerPanel(result) {
  return el("section", { class: "card card--tight stack stack--tight" }, el("h3", {}, "What came back"),
    factList([
      ["Evidence", result.evidence], ["HTTP status", result.http_status], ["Sent to", result.location],
      ["Gateway decrypted it", decrypted(result)], ["Sent at", clockTime(result.sent_at)], ["Time taken", formatMs(result.ms)],
      ["Provider key", result.dummy_key && "A placeholder. No key is saved in Settings."],
    ]),
    result.snippet && el("details", { class: "gw-more" }, el("summary", {}, "Show the answer"), el("pre", { class: "gw-code" }, result.snippet)));
}

function logPanel(result, { isConnected, lookAgain }) {
  const log = result.log_match;
  const proof = logProof(result, isConnected);
  return el("section", { class: "card card--tight stack stack--tight", dataset: { proof: proof.state } }, el("h3", {}, "Gateway log"),
    el("p", {}, el("strong", {}, proof.title)), proof.text && el("p", { class: "small muted" }, proof.text),
    log && factList([
      ["Log time", clockTime(log.time)], ["Prompt sent at", clockTime(result.sent_at)], ["Action", log.action], ["Blade", log.blade], ["Rule", log.rule],
      ["Protection", log.protection], ["Log ID", log.log_id],
    ]),
    result.local_ip && el("p", { class: "small muted" }, "In SmartConsole > Logs & Events search for ", el("code", {}, `src:${result.local_ip}`)),
    isConnected && el("div", {}, lookAgain));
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
  const category = result.category && detectorTag(result.category);
  return [
    messagePanel(verdict),
    el("section", { class: "card stack" },
      el("div", { class: "cluster" }, matchPill(result), category, result.confidence_label && el("span", { class: "small muted" }, `Confidence ${result.confidence_label}`),
        category && result.category_source && el("span", { class: "small muted" }, `Category from ${result.category_source === "lakera" ? "AI Guardrails" : `the ${result.category_source}`}`)),
      el("blockquote", { class: "gw-prompt" }, result.prompt), path),
    context.closingLine && el("p", { class: "gw-say" }, context.closingLine),
    (result.diagnosis || []).length > 0 && callout("warn", result.matched ? "Good to know" : "Why this is not the expected result", el("ul", {}, result.diagnosis.map((line) => el("li", {}, sentence(line))))),
    result.error && errorBlock(result.error, { tone: "warn" }),
    el("div", { class: "gw-columns gw-columns--even" }, answerPanel(result), logPanel(result, context)),
  ].filter(Boolean);
}

/** One line per prompt, the newest first. `onOpen` shows the large result. */
export function historyTable(results, gateway, onOpen) {
  return el("div", { class: "table-wrap" }, el("table", { class: "table" },
    el("thead", {}, el("tr", {}, ["Result", "Prompt", "Expectation", "Time"].map((name) => el("th", { scope: "col" }, name)))),
    el("tbody", {}, [...results].reverse().map((result) => {
      const verdict = resultVerdict(result, { provider: providerLabel(result.provider), gateway });
      return el("tr", {}, el("td", { class: "is-fit" }, pill(verdict.title, verdict)),
        el("td", { class: "is-wide" }, el("button", { class: "table__open", type: "button", onclick: () => onOpen(result) }, shorten(result.prompt, 140))),
        el("td", { class: "is-fit" }, matchPill(result)), el("td", { class: "is-fit" }, clockTime(result.sent_at)));
    }))));
}
