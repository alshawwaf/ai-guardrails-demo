// A run without a trace: a benchmark, a run through the gateway, or one of an older version.
// It shows what was saved and says why there is no more.

import { el } from "../../core/dom.js";
import { formatMs } from "../../core/format.js";
import { callout, detectorTag, pill, verdictPanel } from "../../components/status.js";
import { textBox } from "../../components/trace/texts.js";
import { verdictText } from "../../domain/runs.js";
import { savedReply, whyNoTrace } from "./about.js";

const STATE = Object.freeze({
  detected: ["Found a threat", { tone: "warn", icon: "alert" }],
  passed: ["Found nothing", { tone: "ok", icon: "check" }],
  not_covered: ["Not covered", { icon: "off" }],
  not_set_up: ["Not set up", { icon: "off" }],
  failed: ["Failed", { tone: "warn", icon: "error", failed: true }],
});

const tags = (types) => el("span", { class: "cluster" }, types.map(detectorTag));

function products(rows) {
  const row = (vendor) => {
    const [label, look] = Object.hasOwn(STATE, String(vendor.state)) ? STATE[vendor.state] : ["Unknown", { tone: "warn", icon: "help" }];
    return el("tr", {},
      el("th", { scope: "row" }, vendor.vendor),
      el("td", {}, pill(label, look)),
      el("td", {}, vendor.error ? vendor.error : tags(vendor.detections)),
      el("td", { class: "num" }, vendor.ms === null ? "" : formatMs(vendor.ms)));
  };
  return el("div", { class: "table-wrap" }, el("table", { class: "table run__products" },
    el("caption", { class: "sr-only" }, "What each product said"),
    el("thead", {}, el("tr", {}, ["Product", "Result", "Found", "Time"].map((name) => el("th", { scope: "col" }, name)))),
    el("tbody", {}, rows.map(row))));
}

export function createSummary(run) {
  const reply = savedReply(run);
  const part = (title, ...content) => el("section", { class: "stack" }, el("h2", { class: "run__part" }, title), content);
  return el("div", { class: "trace" },
    verdictPanel(run.verdict, { text: verdictText(run) }),
    run.error && callout("warn", "What went wrong", el("p", {}, run.error)),
    callout("info", "This run has no single steps to show", el("p", {}, whyNoTrace(run))),
    run.vendors?.length > 0 && part("What each product said", products(run.vendors)),
    !run.vendors && run.attack_vectors.length > 0 && part("What was found", tags(run.attack_vectors)),
    part("What came in", textBox("Prompt", run.prompt)),
    reply && part("What the user received", reply.text ? textBox("Reply", reply.text) : el("p", { class: "muted" }, reply.note)));
}
