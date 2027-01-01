// The same text at three places: what came in, what the model saw, what the user receives.

import { el, uniqueId } from "../../core/dom.js";
import { icon } from "../icons.js";
import { deliveredText, joinPieces, markedText, revealedText, textBox } from "./texts.js";
import { nothingWords, stageOf } from "./words.js";

const KIND = { email: "Email", web_page: "Web page", file: "File", record: "Record" };
const nothing = (text) => el("p", { class: "flow__nothing" }, icon("off"), el("span", {}, text));

/** texts[] of a stage by the number of the message. */
const marksOf = (stage, skip = null) => new Map((stage?.texts ?? []).filter((text) => text.target !== skip).map((text) => [text.message_id, text.segments]));

const callText = (call) => `${call.function.name}(${call.function.arguments})`;

/** Calls the assistant wants to make, as lines of code. */
const toolCalls = (calls) => calls.map((call) => textBox("Tool call", el("code", {}, callText(call))));

function whatCameIn(trace) {
  const inbound = stageOf(trace, "inbound");
  // With the inbound scan off, the outbound scan looked at the prompt too. Its finds in the reply stay out.
  const marks = marksOf(inbound?.detectors?.length ? inbound : stageOf(trace, "outbound"), "reply");
  const documents = new Map((trace.input.documents ?? []).map((document) => [document.message_id, document]));
  const { messages } = trace.input;
  const lastUser = messages.findLastIndex((message) => message.role === "user");
  return messages.flatMap((message, index) => {
    if (message.role === "system" || message.role === "developer") return [];
    const document = documents.get(index);
    const segments = marks.get(index);
    const text = segments ? markedText(segments) : message.content;
    if (document) return [textBox(`${KIND[document.kind] ?? "Document"}: ${document.name}`, revealedText(segments ? joinPieces(segments, document.segments) : document.segments))];
    if (message.role === "tool") return [textBox("Tool result", text)];
    if (message.role === "assistant") {
      const calls = (message.tool_calls ?? []).filter((call) => !trace.input.documents?.some((d) => d.tool_call_id === call.id));
      const label = trace.mode === "scan_only" && index === messages.length - 1 ? "Reply that was scanned (written in advance, not by a model)" : "Assistant, earlier";
      return [message.content && textBox(label, text), ...toolCalls(calls)].filter(Boolean);
    }
    return [textBox(index === lastUser ? "Prompt" : "User, earlier", text)];
  });
}

function whatTheModelSaw(trace) {
  const model = stageOf(trace, "model");
  const inbound = stageOf(trace, "inbound");
  if (!model || model.status === "off") return [nothing("No model was asked in this run.")];
  if (model.status === "skip") return [nothing("Nothing. The run stopped before the model.")];
  const system = trace.input.messages.filter((message) => message.role === "system" || message.role === "developer");
  const masked = inbound?.status === "mask" ? inbound.texts : [];
  return [
    system.map((message) => textBox("System prompt", message.content)),
    masked.map((text) => textBox(text.target === "prompt" ? "Prompt, masked" : "Text, masked", markedText(text.segments, { replaced: true }))),
    el("p", { class: "small muted" }, masked.length ? "Everything else went to the model unchanged." : "Everything on the left, unchanged."),
    trace.input.tools.length > 0 && textBox("Tools it may call", trace.input.tools.map((tool) => tool.function.name).join(", ")),
  ];
}

function whatTheUserReceives(trace, onWithheld) {
  const { delivered, withheld } = trace;
  const why = nothingWords(delivered.reason);
  const reply = delivered.segments.length > 0
    && textBox(delivered.reason === "masked" ? "Reply, masked" : "Reply", deliveredText(delivered.segments), { tone: "reply" });
  return [
    why ? nothing(why) : [reply, toolCalls(delivered.tool_calls ?? [])],
    stageOf(trace, "model")?.truncated && el("p", { class: "small muted" }, "The model stopped at its length limit, so the reply is not complete."),
    withheld && onWithheld && el("button", { class: "btn btn--sm btn--ghost flow__withheld", type: "button", onclick: onWithheld }, icon("masked"), "Presenter: see the original reply"),
  ];
}

/** @param {{onWithheld?: () => void}} [options] opens the presenter view with the reply that was held back */
export function textFlow(trace, { onWithheld } = {}) {
  const column = (id, title, content) => {
    const titleId = uniqueId("flow");
    return el("section", { class: "flow__step", dataset: { step: id }, "aria-labelledby": titleId, tabindex: "-1" }, el("h3", { id: titleId }, title), content);
  };
  return el("div", { class: "flow" },
    column("input", "What came in", whatCameIn(trace)),
    column("model", "What the model saw", whatTheModelSaw(trace)),
    column("delivered", "What the user receives", whatTheUserReceives(trace, onWithheld)));
}
