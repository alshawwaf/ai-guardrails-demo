// The name of a check as a tag. Detectors of AI Guardrails have a colour and a readable name;
// the checks of the other vendors keep the name the vendor gives them.

import { detectorTag } from "../../components/status.js";
import { el } from "../../core/dom.js";

const IN_TOOL = " in a tool definition"; // added by guardrails/scanners/ai_guardrails.py

export function checkTag(vendorId, name, severity) {
  if (vendorId !== "guardrails") return el("span", { class: "tag" }, severity ? `${name}, severity ${severity}` : name);
  if (!name.endsWith(IN_TOOL)) return detectorTag(name);
  const tag = detectorTag(name.slice(0, -IN_TOOL.length));
  tag.append(IN_TOOL);
  return tag;
}
