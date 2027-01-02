// A run without a trace: a benchmark, a run through the gateway, or one of an older version.
// It shows what was saved and says why there is no more.

import { el } from "../../core/dom.js";
import { formatMs } from "../../core/format.js";
import { scrollBox } from "../../components/scroll-box.js";
import { callout, detectorTag, failureText, pill, verdictPanel } from "../../components/status.js";
import { textBox } from "../../components/trace/texts.js";
import { verdictText } from "../../domain/runs.js";
import { vendorLook } from "../../domain/vendors.js";
import { savedReply, whyNoTrace } from "./about.js";

const tags = (types) => el("span", { class: "cluster" }, types.map(detectorTag));

function vendors(rows) {
  const row = (vendor) => {
    const look = vendorLook(vendor.state);
    return el("tr", {},
      el("th", { scope: "row" }, vendor.vendor),
      el("td", {}, pill(look.label, look)),
      el("td", {}, vendor.error ? vendor.error : tags(vendor.detections)),
      el("td", { class: "num" }, vendor.ms === null ? "" : formatMs(vendor.ms)));
  };
  return scrollBox("What each vendor said", el("table", { class: "table run__vendors" },
    el("caption", { class: "sr-only" }, "What each vendor said"),
    el("thead", {}, el("tr", {}, ["Vendor", "Result", "Found", "Time"].map((name) => el("th", { scope: "col" }, name)))),
    el("tbody", {}, rows.map(row))));
}

export function createSummary(run) {
  const reply = savedReply(run);
  const part = (title, ...content) => el("section", { class: "stack" }, el("h2", { class: "run__part" }, title), content);
  return el("div", { class: "trace" },
    verdictPanel(run.verdict, { text: verdictText(run) }),
    run.error && callout("warn", "What went wrong", failureText(run.error)),
    callout("info", "This run has no single steps to show", el("p", {}, whyNoTrace(run))),
    run.vendors?.length > 0 && part("What each vendor said", vendors(run.vendors)),
    !run.vendors && run.attack_vectors.length > 0 && part("What was found", tags(run.attack_vectors)),
    part("What came in", textBox("Prompt", run.prompt)),
    reply && part("What the user received", reply.text ? textBox("Reply", reply.text) : el("p", { class: "muted" }, reply.note)));
}
