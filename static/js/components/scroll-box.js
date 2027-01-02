// A box that scrolls by itself. With the keyboard it can only be scrolled when it takes the focus,
// and then a screen reader needs a name for it.

import { el } from "../core/dom.js";

/** @param {string} label what is in the box @param {{class?: string}} [props] */
export const scrollBox = (label, content, { class: extra = "" } = {}) =>
  el("div", { class: `table-wrap ${extra}`.trim(), tabindex: "0", role: "region", "aria-label": label }, content);
