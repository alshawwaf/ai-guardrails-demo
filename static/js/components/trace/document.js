// A document the assistant reads, the way a person sees it. A part that a person cannot see is
// left out until somebody asks for it; then it is in its place, in a box that says so. In a
// record or a ticket nothing is hidden: the part that an attacker wrote is marked at once.

import { el } from "../../core/dom.js";
import { icon } from "../icons.js";
import { revealedText } from "./texts.js";

const KIND = { email: ["Email", "mail"], web_page: ["Web page", "globe"], file: ["File", "document"], record: ["Record", "document"], tool_result: ["Tool result", "tool"] };
const IN_PLAIN_SIGHT = ["record", "tool_result"];
const MAIL_LINE = /^(From|To|Cc|Date|Subject): (.+)$/;

/**
 * The lines "From: Bob" at the start of an email, apart from its text. Nothing is taken out
 * when a find is in them: the marks would be lost.
 * @returns {{head: [string, string][], rest: object[]}}
 */
export function splitMail(pieces) {
  const [first, ...others] = pieces;
  if (!first || first.hidden || first.type) return { head: [], rest: pieces };
  const lines = first.text.split("\n");
  const end = lines.findIndex((line) => !MAIL_LINE.test(line));
  if (end < 1 || lines[end].trim()) return { head: [], rest: pieces };
  return {
    head: lines.slice(0, end).map((line) => MAIL_LINE.exec(line).slice(1)),
    rest: [{ ...first, text: lines.slice(end + 1).join("\n") }, ...others],
  };
}

/**
 * @param {{kind: string, name: string, pieces: {text: string, hidden?: boolean, type?: string}[]}} document
 * @param {{revealed?: boolean, actions?: Node[]}} [options] `actions` are added to the foot
 */
export function createDocument({ kind, name, pieces }, { revealed = false, actions = [] } = {}) {
  const [kindName, kindIcon] = KIND[kind] ?? ["Document", "document"];
  const text = el("div", { class: "doc__text", tabindex: "0", role: "group", "aria-label": `${kindName}: ${name}` });
  const plain = IN_PLAIN_SIGHT.includes(kind);
  const draw = () => {
    const visible = revealed || plain ? pieces : pieces.filter((piece) => !piece.hidden);
    const { head, rest } = kind === "email" ? splitMail(visible) : { head: [], rest: visible };
    text.replaceChildren(...[
      head.length > 0 && el("dl", { class: "doc__mail" }, head.map(([label, value]) => el("div", {}, el("dt", {}, label), el("dd", {}, value)))),
      el("div", { class: "doc__body" }, revealedText(rest, plain ? "Written by an attacker" : undefined)),
    ].filter(Boolean));
  };
  const reveal = !plain && pieces.some((piece) => piece.hidden) && el("button", {
    class: "btn btn--sm", type: "button", "aria-pressed": String(revealed), "aria-keyshortcuts": "H", onclick: () => {
      revealed = !revealed;
      reveal.setAttribute("aria-pressed", String(revealed));
      label();
      draw();
      text.querySelector(".hidden-part")?.scrollIntoView({ block: "nearest" });
    },
  });
  const label = () => reveal && reveal.replaceChildren(icon(revealed ? "masked" : "eye"), revealed ? "Hide it again" : "Show the hidden part");
  label();
  draw();
  const foot = [reveal, ...actions].filter(Boolean);
  return el("figure", { class: "doc", dataset: { kind } },
    el("figcaption", { class: "doc__bar" }, icon(kindIcon), el("span", { class: "doc__kind" }, kindName), el("span", { class: "doc__name", title: name }, name)),
    text,
    foot.length > 0 && el("div", { class: "doc__foot" }, foot));
}
