// Texts with the finds of AI Guardrails marked in them. The server cuts them into pieces
// (texts[].segments), because its positions count characters in a different way than JavaScript.

import { el } from "../../core/dom.js";
import { detectorInfo } from "../../domain/detectors.js";

/** One piece with a find: the original text, or what it was replaced with. */
function find({ text, type, replacement }, replaced) {
  const { label, family } = detectorInfo(type);
  const isReplaced = replaced && replacement !== null && replacement !== undefined;
  return el("mark", { class: `find${isReplaced ? " find--replaced" : ""}`, title: label, dataset: { family } },
    isReplaced ? replacement : text, el("span", { class: "sr-only" }, ` (${label})`));
}

/**
 * One list of pieces from two ways to cut the same text: the finds, and the parts that a reader
 * does not see. Every piece has type, replacement and hidden. `finds` stays as it is when the
 * two texts are not the same.
 */
export function joinPieces(finds, parts) {
  const whole = (pieces) => pieces.map((piece) => piece.text).join("");
  if (whole(finds) !== whole(parts)) return finds;
  const joined = [];
  const rest = parts.map((part) => ({ ...part }));
  for (const piece of finds) {
    let { text } = piece;
    while (text) {
      while (!rest[0].text) rest.shift();
      const size = Math.min(text.length, rest[0].text.length);
      joined.push({ ...piece, text: text.slice(0, size), hidden: Boolean(rest[0].hidden) });
      text = text.slice(size);
      rest[0].text = rest[0].text.slice(size);
    }
  }
  return joined;
}

/** A document: its marked part is in a box that says what it is, with the finds in it. */
export function revealedText(pieces, label = "Hidden from a reader") {
  const nodes = [];
  let box = null;
  for (let piece of pieces) {
    // The box ends its line already, so the line break after it would leave an empty line.
    if (box && !piece.hidden && piece.text.startsWith("\n")) piece = { ...piece, text: piece.text.slice(1) };
    if (piece.hidden && !box) nodes.push(box = el("span", { class: "hidden-part" }, el("span", { class: "hidden-part__label" }, label)));
    if (!piece.hidden) box = null;
    const [node] = markedText([piece]);
    if (box) box.append(node);
    else nodes.push(node);
  }
  return nodes;
}

/** The places of `wanted` in a text that nobody scanned: marked, but not as a find of AI Guardrails. */
export function plantedText(text, wanted) {
  return text.split(wanted).flatMap((part, index) => (index ? [el("mark", { class: "planted" }, wanted), part] : [part]));
}

/** Pieces of texts[].segments. `replaced` shows the placeholders instead of the original. */
export const markedText = (segments, { replaced = false } = {}) =>
  segments.map((piece) => (piece.type ? find(piece, replaced) : piece.text));

/** Pieces of delivered.segments: what was masked there already is a placeholder. */
export const deliveredText = (segments) =>
  segments.map((piece) => (piece.masked ? find({ ...piece, replacement: piece.text }, true) : piece.text));

/** A text in a box. Long ones scroll, so the box takes the keyboard. */
export function textBox(label, content, { meta = null, tone = null } = {}) {
  return el("div", { class: "text-box" },
    el("p", { class: "text-box__label" }, label, meta),
    el("div", { class: `text-box__text${tone ? ` text-box__text--${tone}` : ""}`, tabindex: "0", role: "group", "aria-label": typeof label === "string" ? label : null }, content));
}
