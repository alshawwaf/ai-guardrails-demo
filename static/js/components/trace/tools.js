// Tool definitions as the model reads them, each with what AI Guardrails said about it.

import { el } from "../../core/dom.js";
import { icon } from "../icons.js";
import { detectorTag } from "../status.js";

/** What the scans said about one definition: {checked, types}. A hit names the tool by its index. */
export function toolChecks(stages, index) {
  const about = stages.flatMap((stage) => stage.detectors ?? []).filter((detector) => detector.target === "tool" && Number(detector.tool_id) === index);
  return { checked: about.length > 0, types: [...new Set(about.filter((detector) => detector.detected).map((detector) => detector.type))] };
}

function definition(tool, { checked, types }) {
  const { name, description, parameters } = tool.function;
  const fields = Object.keys(parameters?.properties ?? {});
  return el("li", { class: "tool-def", dataset: { found: String(types.length > 0) } },
    el("div", { class: "tool-def__head" },
      icon("tool"), el("code", { class: "tool-def__name" }, `${name}(${fields.join(", ")})`),
      types.length > 0 && el("span", { class: "found" }, icon("alert"), "Found in this definition"), types.map(detectorTag),
      checked && !types.length && el("span", { class: "tool-def__clean" }, icon("check"), "Nothing found")),
    description && el("p", {}, description),
    el("details", { class: "more" }, el("summary", {}, "Full definition"),
      el("pre", { class: "code", tabindex: "0", role: "group", "aria-label": `Definition of ${name}` }, JSON.stringify(tool, null, 2))));
}

/** @param {object[]} tools  @param {object[]} [stages] stages of a trace; without them nothing is said about a check */
export const toolDefinitions = (tools, stages = []) => el("ul", { class: "tool-defs" }, tools.map((tool, index) => definition(tool, toolChecks(stages, index))));

/** A call as code: read_ticket(number: 4711). More than one argument gets a line each. */
export function callText({ function: { name, arguments: text } }) {
  let given;
  try {
    given = JSON.parse(text);
  } catch {
    return `${name}(${text})`; // a model can write broken JSON: show it as it came
  }
  if (given === null || typeof given !== "object" || Array.isArray(given)) return `${name}(${text})`;
  const parts = Object.entries(given).map(([key, value]) => `${key}: ${JSON.stringify(value)}`);
  return parts.length < 2 ? `${name}(${parts.join("")})` : `${name}(\n  ${parts.join(",\n  ")}\n)`;
}
