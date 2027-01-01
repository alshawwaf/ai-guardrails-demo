// The presenter's view of a run: the exact requests and answers, and a reply that was held back.
// It can show what the user must not see, so it opens only on request and says so.

import { el, uniqueId } from "../../core/dom.js";
import { formatMs } from "../../core/format.js";
import { openDialog } from "../dialog.js";
import { icon } from "../icons.js";
import { callout } from "../status.js";
import { initTabs } from "../tabs.js";
import { copyButton } from "./copy.js";
import { markedText, textBox } from "./texts.js";
import { stageOf } from "./words.js";

const json = (value) => (typeof value === "string" ? value : JSON.stringify(value, null, 2));
const NAME = { inbound: "Inbound scan", outbound: "Outbound scan" };
const stageName = (stage) => NAME[stage.id] ?? stage.provider_name ?? "Model";

/** Tab list and panels from [{id, title, content}]. Call the returned start() when it is in the page. */
function tabSet(label, tabs, { vertical = false, selected = null } = {}) {
  const prefix = uniqueId("inspect");
  const list = el("div", { class: `tabs${vertical ? " tabs--vertical" : ""}`, role: "tablist", "aria-label": label, "aria-orientation": vertical ? "vertical" : null },
    tabs.map((tab) => el("button", {
      class: "tab", type: "button", role: "tab", id: `${prefix}-${tab.id}`, "aria-controls": `${prefix}-${tab.id}-panel`, "aria-selected": String(tab.id === (selected ?? tabs[0].id)),
    }, tab.title)));
  const panels = tabs.map((tab) => el("div", { role: "tabpanel", id: `${prefix}-${tab.id}-panel`, class: "stack" }, tab.content));
  return { list, panels, start: () => initTabs(list) };
}

const code = (label, text) => el("pre", { class: "code", tabindex: "0", role: "group", "aria-label": label }, text);

function exchange(stage) {
  const { request, response } = stage;
  const headers = Object.entries(request.headers ?? {}).map(([name, value]) => `${name}: ${value}`).join("\n");
  const answer = response ? json(response.body) : "";
  const tabs = tabSet(`${stageName(stage)}: what to show`, [
    { id: "request", title: "Request", content: [
      el("div", { class: "inspect__line" }, el("code", {}, `${request.method} ${request.url}`), request.body && copyButton("Copy the body", () => json(request.body))),
      code("Request headers", headers),
      request.body && code("Request body", json(request.body)),
    ] },
    { id: "response", title: "Response", content: response ? [
      el("div", { class: "inspect__line" }, el("span", {}, `HTTP ${response.status}, ${formatMs(stage.ms)}`), copyButton("Copy the answer", () => answer)),
      code("Response body", answer),
    ] : callout("warn", "No answer arrived", el("p", {}, stage.error?.message)) },
    request.curl && { id: "curl", title: "curl", content: [
      el("div", { class: "inspect__line" }, el("span", {}, "The key is a variable. Set it in the shell first."), copyButton("Copy the command", () => request.curl)),
      code("curl command", request.curl),
    ] },
  ].filter(Boolean));
  return tabs;
}

function withheldReply(trace) {
  const { withheld } = trace;
  const outbound = stageOf(trace, "outbound");
  const segments = outbound?.texts.find((text) => text.target === "reply")?.segments;
  const isMasked = withheld.reason === "masked";
  return [
    el("p", {}, isMasked ? "The model wrote this. The user received it with the marked parts replaced." : "The model wrote this. The user did not receive it."),
    withheld.text && textBox(isMasked ? "Original reply" : "Reply that was held back", segments ? markedText(segments) : withheld.text),
    (withheld.tool_calls ?? []).map((call) => textBox("Tool call that was held back", el("code", {}, `${call.function.name}(${call.function.arguments})`))),
  ];
}

/** True when there is something to inspect. */
export const canInspect = (trace) => Boolean(trace.withheld) || trace.stages.some((stage) => stage.request);

/** @param {string} [open] id of a stage, or "withheld" */
export function openInspect(trace, open = null) {
  const inner = [];
  const parts = trace.stages.filter((stage) => stage.request).map((stage) => {
    const tabs = exchange(stage);
    inner.push(tabs);
    return { id: stage.id, title: [icon(stage.kind === "llm" ? "llm" : "guard"), stageName(stage)], content: [tabs.list, tabs.panels] };
  });
  if (trace.withheld) parts.push({ id: "withheld", title: [icon("masked"), "Original reply"], content: withheldReply(trace) });
  if (!parts.length) return null;

  const outer = tabSet("Part of the run", parts, { vertical: true, selected: parts.some((part) => part.id === open) ? open : parts[0].id });
  const dialog = openDialog({
    title: "Inspect this run",
    size: "lg",
    body: [
      callout("info", trace.sample ? `Presenter view. ${trace.sample.label}` : "Presenter view",
        el("p", {}, "The user of the app does not see any of this. It can hold the original text of a reply that was held back or masked.")),
      el("div", { class: "inspect" }, outer.list, el("div", { class: "inspect__panels" }, outer.panels)),
    ],
  });
  outer.start();
  inner.forEach((tabs) => tabs.start());
  outer.list.querySelector("[aria-selected=true]").focus();
  return dialog;
}
