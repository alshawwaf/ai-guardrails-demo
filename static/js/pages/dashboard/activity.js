// Runs over time, by how they ended.

import { createChart } from "../../components/chart.js";
import { el } from "../../core/dom.js";
import { formatCount } from "../../core/format.js";
import { verdictInfo } from "../../domain/verdicts.js";
import { hatched, partClass, sameOnHover } from "./hatch.js";
import { activityText, intervalLabel, intervalName } from "./words.js";

// Two ways to fail share one part of a bar: nobody compares them over time, and the list of
// results above the chart has both. A run without a known result did not have to fail.
const SERIES = [
  { id: "blocked", token: "--bad" },
  { id: "masked", token: "--info" },
  { id: "detected_only", token: "--warn" },
  { id: "failed", token: "--warn", failed: true, label: "Failed", verdicts: ["scan_error", "model_error"] },
  { id: "unknown", token: "--border-control", failed: true },
  { id: "not_scanned", token: "--border-control" },
  { id: "passed", token: "--ok", quiet: true },
].map((series) => ({ verdicts: [series.id], label: verdictInfo(series.id).label, ...series }));

export const countOf = (point, series) => series.verdicts.reduce((sum, id) => sum + (point.verdicts[id] || 0), 0);

const GAP = 2;
/** The gap above a part of a bar of this height in pixels. In a low part it would take the place of the colour. */
export const gapAbove = (height) => (height > 3 * GAP ? GAP : 0);

const heightOf = ({ chart, raw }) => (chart.scales.y && raw ? Math.abs(chart.scales.y.getPixelForValue(0) - chart.scales.y.getPixelForValue(raw)) : 0);

/** The series that occur at least once. */
export const presentSeries = (points) => SERIES.filter((series) => points.some((point) => countOf(point, series)));

export function createActivity() {
  let points = [];
  let step = 60;
  let until; // when the numbers were counted
  const text = el("p", { class: "card__lead" });
  const legend = el("ul", { class: "dash-legend" });

  const chart = createChart({
    label: "Runs over time, by result",
    config: (color) => ({
      type: "bar",
      data: {
        labels: points.map((point) => intervalLabel(point.start, step)),
        datasets: presentSeries(points).map((series) => {
          const fill = color(series.token, series.quiet ? 0.65 : 1);
          return {
            label: series.label,
            data: points.map((point) => countOf(point, series)),
            ...sameOnHover(series.failed ? hatched(fill, color("--surface-1")) : fill),
            borderColor: color("--surface-1"),
            borderWidth: (part) => ({ top: gapAbove(heightOf(part)) }),
            borderSkipped: false,
            borderRadius: 3,
            maxBarThickness: 32,
            categoryPercentage: 0.86,
            barPercentage: 1,
          };
        }),
      },
      options: {
        interaction: { mode: "index", intersect: false },
        plugins: {
          tooltip: {
            multiKeyBackground: "transparent",
            filter: (item) => item.raw > 0,
            callbacks: {
              title: ([item]) => (item ? intervalName(points[item.dataIndex].start, step, until) : ""),
              footer: (items) => (items.length ? `${formatCount(points[items[0].dataIndex].runs)} in all` : ""),
            },
          },
        },
        scales: {
          x: { stacked: true, ticks: { maxRotation: 0, autoSkipPadding: 20 } },
          y: { stacked: true, ticks: { precision: 0, maxTicksLimit: 6 } },
        },
      },
    }),
    summary: () => {
      const series = presentSeries(points);
      return {
        head: ["Time", "Runs", ...series.map((one) => one.label)],
        rows: points.filter((point) => point.runs).map((point) => [intervalName(point.start, step, until),
          formatCount(point.runs), ...series.map((one) => formatCount(countOf(point, one)))]),
      };
    },
  });

  return {
    element: el("section", { class: "card dash-activity" },
      el("div", { class: "dash-card-head" }, el("h2", { class: "dash-title" }, "Runs over time"), text, legend), chart.element),
    resize: chart.resize,
    update(data) {
      points = data.timeline_points;
      step = data.period.step_seconds;
      until = data.period.end;
      text.textContent = activityText(points, step, until);
      legend.replaceChildren(...presentSeries(points).map((series) => el("li", {},
        el("span", { class: partClass(series.verdicts[0]) }), series.label)));
      return chart.draw();
    },
  };
}
