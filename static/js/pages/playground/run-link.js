// The link from a result to the page of its run.

import { el } from "../../core/dom.js";
import { runUrl } from "../../domain/runs.js";

/** In a new tab: the prompt and the result would be gone after the way back.
 *  @param {{both?: boolean, label?: string}} [options] both: the page shows the two runs of a comparison */
export const runLink = (id, { both = false, label = both ? "Open or print both runs" : "Open or print this run" } = {}) =>
  el("a", { class: "small", href: `${runUrl(id)}${both ? "#both" : ""}`, target: "_blank", rel: "noopener", "aria-keyshortcuts": "R" },
    label, el("span", { class: "sr-only" }, " (opens a new tab)"));
