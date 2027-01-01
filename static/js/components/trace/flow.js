// The same text at three places: what came in, what the model saw, what the user receives.

import { el, uniqueId } from "../../core/dom.js";
import { icon } from "../icons.js";
import { createDocument } from "./document.js";
import { deliveredText, joinPieces, markedText, plantedText, textBox } from "./texts.js";
import { callText, toolDefinitions } from "./tools.js";
import { isForTheApp, isOnlyCall, nothingWords, stageOf } from "./words.js";

const nothing = (text) => el("p", { class: "flow__nothing" }, icon("off"), el("span", {}, text));

/** texts[] of a stage by the number of the message. */
const marksOf = (stage, skip = null) => new Map((stage?.texts ?? []).filter((text) => text.target !== skip).map((text) => [text.message_id, text.segments]));

/** Calls the assistant wants to make, as lines of code. */
const toolCalls = (calls) => calls.map((call) => textBox("Tool call", el("code", {}, callText(call))));

/** @param {boolean} [revealed] show the hidden part of a document at once */
export function whatCameIn(trace, revealed = false) {
  const inbound = stageOf(trace, "inbound");
  // With the inbound scan off, the outbound scan looked at the prompt too. Its finds in the reply stay out.
  const marks = marksOf(inbound?.detectors?.length ? inbound : stageOf(trace, "outbound"), "reply");
  const documents = new Map((trace.input.documents ?? []).map((document) => [document.message_id, document]));
  const { messages } = trace.input;
  const lastUser = messages.findLastIndex((message) => message.role === "user");
  const texts = messages.flatMap((message, index) => {
    if (message.role === "system" || message.role === "developer") return [];
    const document = documents.get(index);
    const segments = marks.get(index);
    const text = segments ? markedText(segments) : message.content;
    if (document) return [createDocument({ kind: document.kind, name: document.name, pieces: segments ? joinPieces(segments, document.segments) : document.segments }, { revealed })];
    if (message.role === "tool") return [textBox("Tool result", text)];
    if (message.role === "assistant") {
      const calls = (message.tool_calls ?? []).filter((call) => !trace.input.documents?.some((d) => d.tool_call_id === call.id));
      const label = trace.mode === "scan_only" && index === messages.length - 1 ? "Reply that was scanned (written in advance, not by a model)" : "Assistant, earlier";
      return [message.content && textBox(label, text), ...toolCalls(calls)].filter(Boolean);
    }
    return [textBox(index === lastUser ? "Prompt" : "User, earlier", text)];
  });
  const { tools } = trace.input;
  return [texts, tools.length > 0 && el("div", { class: "text-box" },
    el("p", { class: "text-box__label" }, tools.length === 1 ? "Tool definition" : "Tool definitions"), toolDefinitions(tools, trace.stages))];
}

/** The texts in which the inbound scan replaced personal data. */
export function maskedTexts(trace) {
  const inbound = stageOf(trace, "inbound");
  return inbound?.status === "mask" ? inbound.texts : [];
}

/**
 * @param {string} [input] how the sentence names the input
 * @param {object[]} [masked] the texts with personal data that were replaced. Without them, those of this run.
 * @param {boolean} [replaced] false: this model saw them as they were written
 */
export function whatTheModelSaw(trace, input = "Everything that came in", masked = maskedTexts(trace), replaced = true) {
  const model = stageOf(trace, "model");
  if (!model || model.status === "off") return [nothing("No model was asked in this run.")];
  if (model.status === "skip") return [nothing("Nothing. The run stopped before the model.")];
  // Without a reply nobody knows what the model read, only what was sent.
  if (model.status === "error") {
    return [nothing(model.response ? "Not known. The provider answered with an error and not with a reply."
      : model.request ? "Not known. The request got no answer." : "Nothing. No request was sent.")];
  }
  const system = trace.input.messages.filter((message) => message.role === "system" || message.role === "developer");
  return [
    system.map((message) => textBox("System prompt", message.content)),
    masked.map((text) => textBox(`${text.target === "prompt" ? "Prompt" : "Text"}, ${replaced ? "masked" : "as it was written"}`, markedText(text.segments, { replaced }))),
    el("p", { class: "small muted" }, masked.length && replaced ? "Everything else went to the model unchanged." : `${input}, unchanged.`),
    trace.input.tools.length > 0 && textBox("Tools it may call", trace.input.tools.map((tool) => tool.function.name).join(", ")),
  ];
}

/** The heading over whatTheUserReceives(). */
export const receivesTitle = (trace) => `What the ${isForTheApp(trace) ? "app" : "user"} receives`;

/**
 * @param {(() => void)|null} onWithheld opens the presenter view with a reply that was held back
 * @param {string|null} planted a made-up secret to mark in the reply
 */
export function whatTheUserReceives(trace, onWithheld, planted = null) {
  const { delivered, withheld } = trace;
  const isCall = isOnlyCall(withheld);
  const why = isCall && delivered.reason === "blocked_outbound" ? "Nothing from the model. The tool call was held back, so no tool is called." : nothingWords(delivered.reason);
  const reply = delivered.segments.length > 0
    && textBox(delivered.reason === "masked" ? "Reply, masked" : "Reply", planted ? plantedText(delivered.text, planted) : deliveredText(delivered.segments), { tone: "reply" });
  return [
    why ? nothing(why) : [reply, toolCalls(delivered.tool_calls ?? [])],
    stageOf(trace, "model")?.truncated && el("p", { class: "small muted" }, "The model stopped at its length limit, so the reply is not complete."),
    withheld && onWithheld && el("button", { class: "btn btn--sm btn--ghost flow__withheld", type: "button", onclick: onWithheld }, icon("masked"), `Presenter: see the original ${isCall ? "tool call" : "reply"}`),
  ];
}

/** @param {{onWithheld?: () => void, revealed?: boolean}} [options] onWithheld opens the presenter view with the reply that was held back */
export function textFlow(trace, { onWithheld, revealed } = {}) {
  const column = (id, title, content) => {
    const titleId = uniqueId("flow");
    return el("section", { class: "flow__step", dataset: { step: id }, "aria-labelledby": titleId, tabindex: "-1" }, el("h3", { id: titleId }, title), content);
  };
  return el("div", { class: "flow" },
    column("input", "What came in", whatCameIn(trace, revealed)),
    column("model", "What the model saw", whatTheModelSaw(trace)),
    column("delivered", receivesTitle(trace), whatTheUserReceives(trace, onWithheld)));
}
