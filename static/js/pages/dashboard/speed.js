// What scanning costs in milliseconds, and how fast each model was.

import { createChart } from "../../components/chart.js";
import { scrollBox } from "../../components/scroll-box.js";
import { emptyState } from "../../components/state.js";
import { scanTitle } from "../../components/trace/words.js";
import { el } from "../../core/dom.js";
import { formatCount, formatMs } from "../../core/format.js";
import { providerLabel } from "../../domain/providers.js";
import { sameOnHover } from "./hatch.js";
import { logsUrl } from "./links.js";
import { scanCost, slowEndText } from "./words.js";

// Scans stand out and the model steps back. Colours are left to the results.
const STEPS = [
  { id: "inbound", label: scanTitle({ id: "inbound" }), token: "--text" },
  { id: "model", label: "Model", token: "--border-control" },
  { id: "outbound", label: scanTitle({ id: "outbound" }), token: "--text" },
];

export function createStepTimes() {
  let steps = null;
  const rows = () => STEPS.filter((step) => steps[step.id].runs);
  const cost = el("div", { class: "dash-cost" });
  const note = el("p", { class: "muted small help" }, "Not in it: agent walk-throughs, Gateway Mode runs, steps that failed, and runs that an older version saved without times.");
  const legend = el("ul", { class: "dash-legend" });

  const chart = createChart({
    label: "Time of each step of a run",
    config: (color) => {
      const shown = rows();
      const bar = (label, values, alpha) => ({
        label, data: values, ...sameOnHover(shown.map((step) => color(step.token, alpha))),
        borderRadius: 3, borderSkipped: "start", barThickness: 20,
      });
      return {
        type: "bar",
        data: {
          labels: shown.map((step) => [step.label, formatMs(steps[step.id].median_ms)]),
          datasets: [
            bar("Typical (median)", shown.map((step) => steps[step.id].median_ms), 1),
            bar("Slow end", shown.map((step) => steps[step.id].p95_ms - steps[step.id].median_ms), 0.35),
          ],
        },
        options: {
          indexAxis: "y",
          interaction: { mode: "index", axis: "y", intersect: false },
          layout: { padding: { right: 8 } },
          plugins: {
            tooltip: {
              multiKeyBackground: "transparent",
              callbacks: {
                title: ([item]) => shown[item.dataIndex].label,
                label: (item) => {
                  const step = steps[shown[item.dataIndex].id];
                  return item.datasetIndex === 0 ? `Typical (median): ${formatMs(step.median_ms)}` : `${slowEndText(step.runs)}: ${formatMs(step.p95_ms)}`;
                },
                footer: ([item]) => `${formatCount(steps[shown[item.dataIndex].id].runs)} measured`,
              },
            },
          },
          scales: {
            x: { stacked: true, beginAtZero: true, border: { display: false }, grid: { display: true }, ticks: { callback: formatMs, maxTicksLimit: 6 } },
            y: { stacked: true, grid: { display: false }, border: { display: true }, ticks: { color: color("--text") } },
          },
        },
      };
    },
    summary: () => ({
      head: ["Step", "Measured", "Typical (median)", "Slow end"],
      rows: STEPS.map(({ id, label }) => [label, formatCount(steps[id].runs), formatMs(steps[id].median_ms), formatMs(steps[id].p95_ms)]),
    }),
  });
  const nothing = el("div", {}, emptyState("No times yet", "The steps of Playground runs are measured here. Gateway Mode only knows the time of a whole request."));

  return {
    element: el("section", { class: "card dash-speed" },
      el("div", { class: "dash-card-head" }, el("h2", { class: "dash-title" }, "Time per step of Playground runs"), legend), cost, chart.element, nothing, note),
    resize: chart.resize,
    update({ latency }) {
      steps = latency.steps;
      const any = rows().length > 0;
      const found = scanCost(latency);
      cost.hidden = !any;
      cost.replaceChildren(...(found
        ? [el("span", { class: "dash-cost__value" }, found.value), el("p", { class: "dash-cost__text" }, found.text)]
        : [el("p", { class: "muted" }, "No run had both a scan and an answer of the model, so there is no cost of scanning to show.")]));
      chart.element.hidden = note.hidden = legend.hidden = !any;
      nothing.hidden = any;
      const most = Math.max(...STEPS.map(({ id }) => steps[id].runs));
      legend.replaceChildren(
        el("li", {}, el("span", { class: "dash-part dash-part--median" }), "Typical (median)"),
        el("li", {}, el("span", { class: "dash-part dash-part--slow" }), slowEndText(most)));
      return any ? chart.draw() : undefined;
    },
  };
}

export function createModels() {
  const body = scrollBox("Models in Playground runs");
  // The list in Logs is longer than "Asked": it has the runs that were stopped before the model too.
  const note = el("p", { class: "muted small help" },
    el("span", { class: "dash-only-screen" }, "A name opens all runs with this model, also those that were stopped before it was asked. "), "Runs that an older version saved without times are not counted here.");
  return {
    element: el("section", { class: "card card--flush dash-models" }, el("div", { class: "card__head" }, el("h2", { class: "dash-title" }, "Models in Playground runs")), body, note),
    update({ models }, period) {
      note.hidden = !models.length;
      if (!models.length) {
        body.replaceChildren(emptyState("No model was asked", "Scans without a model and blocked prompts never reach one."));
        return;
      }
      body.replaceChildren(el("table", { class: "table" },
        el("caption", { class: "sr-only" }, "Models that were asked, with their times"),
        el("thead", {}, el("tr", {}, ["Model", "Asked", "Typical", "Slow end", "Failed"].map((head, i) => el("th", { scope: "col", class: i ? "is-num" : null }, head)))),
        el("tbody", {}, models.map((model) => modelRow(model, period)))));
    },
  };
}

function modelRow({ provider, model, asked, failed, median_ms: median, p95_ms: slow }, period) {
  const number = (text, props = {}) => el("td", { class: "is-num", ...props }, text);
  return el("tr", {},
    el("th", { scope: "row" },
      el("a", { class: "dash-model", href: logsUrl(period, { provider: provider || "", model: model || "" }) }, model || providerLabel(provider)),
      model && provider && el("span", { class: "dash-model__provider" }, providerLabel(provider))),
    number(formatCount(asked)), number(formatMs(median)), number(formatMs(slow)),
    number(failed ? el("span", { class: "dash-failed" }, formatCount(failed)) : "0"));
}
