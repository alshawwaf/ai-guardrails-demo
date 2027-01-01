// Charts with Chart.js. The library is loaded when the first chart is drawn. Colours come from
// the design tokens, and every chart is drawn again when the theme changes.

import { el, prefersReducedMotion } from "../core/dom.js";
import { scrollBox } from "./scroll-box.js";

const LIBRARY = new URL("../../vendor/chart.umd.js", import.meta.url).href;

let library = null;
function loadLibrary() {
  library ??= new Promise((resolve, reject) => {
    if (window.Chart) { resolve(window.Chart); return; }
    const script = el("script", { src: LIBRARY });
    script.addEventListener("load", () => resolve(window.Chart));
    script.addEventListener("error", () => {
      library = null; // the next chart tries again
      script.remove();
      reject(new Error("The chart library could not be loaded. Reload the page."));
    });
    document.head.append(script);
  });
  return library;
}

/** Token values as colours a canvas understands: color("--ok"), color("--ok", 0.5). */
function tokenReader() {
  const probe = el("span", { hidden: true });
  document.body.append(probe);
  return {
    color(token, alpha = 1) {
      const value = alpha === 1 ? `var(${token})` : `color-mix(in srgb, var(${token}) ${alpha * 100}%, transparent)`;
      probe.style.color = value;
      return getComputedStyle(probe).color;
    },
    done: () => probe.remove(),
  };
}

function baseOptions(color) {
  const root = getComputedStyle(document.documentElement);
  const size = parseFloat(root.fontSize) * 0.8125;
  const family = root.getPropertyValue("--font-sans");
  const axis = { border: { color: color("--border-control") }, ticks: { color: color("--text-muted"), font: { size, family } } };
  return {
    responsive: true,
    maintainAspectRatio: false,
    color: color("--text-muted"),
    font: { size, family },
    plugins: {
      legend: { display: false, position: "bottom", labels: { color: color("--text"), font: { size, family }, boxWidth: size, boxHeight: size } },
      tooltip: {
        backgroundColor: color("--surface-2"), titleColor: color("--text"), bodyColor: color("--text"),
        borderColor: color("--border-control"), borderWidth: 1, padding: 10, cornerRadius: 6, boxPadding: 4,
        titleFont: { size, family }, bodyFont: { size, family },
      },
    },
    scales: {
      x: { ...axis, grid: { color: color("--border"), display: false } },
      y: { ...axis, beginAtZero: true, grid: { color: color("--border") }, border: { display: false } },
    },
  };
}

/** Deep merge of plain objects; anything else in `over` replaces the value in `base`. */
export function merge(base, over) {
  const plain = (value) => Object.prototype.toString.call(value) === "[object Object]";
  if (!plain(base) || !plain(over)) return over === undefined ? base : over;
  const out = { ...base };
  for (const key of Object.keys(over)) out[key] = merge(base[key], over[key]);
  return out;
}

/**
 * @param {{label: string, config: (color: Function) => object, summary: () => {head: string[], rows: any[][]}}} settings every column but the first has numbers
 *   config   returns a Chart.js configuration; take every colour from color("--token")
 *   summary  the same numbers as a table, for everyone who cannot read the picture
 * @returns {{element: HTMLElement, draw: () => Promise<void>, resize: () => void, destroy: () => void}} call draw() when the data changed
 */
export function createChart({ label, config, summary }) {
  const canvas = el("canvas", { role: "img", "aria-label": label });
  const box = el("div", { class: "chart__box" }, canvas);
  const table = scrollBox(`${label}, as a table`);
  const details = el("details", { class: "chart__data" }, el("summary", {}, "Show as a table"), table);
  const element = el("figure", { class: "chart" }, box, details);
  let chart = null;
  let isMissing = false; // the library did not come, and a sentence stands in for the picture
  let dead = false;

  const fillTable = () => {
    const { head, rows } = summary();
    table.replaceChildren(el("table", { class: "table" }, el("caption", { class: "sr-only" }, label),
      el("thead", {}, el("tr", {}, head.map((text, i) => el("th", { scope: "col", class: i ? "is-num" : null }, text)))),
      el("tbody", {}, rows.map((row) => el("tr", {}, row.map((value, i) => (i === 0 ? el("th", { scope: "row" }, value) : el("td", { class: "is-num" }, value))))))));
  };
  const render = (animate) => {
    const reader = tokenReader();
    const wanted = config(reader.color);
    const options = merge(baseOptions(reader.color), wanted.options || {});
    reader.done();
    options.animation = animate && !prefersReducedMotion() ? { duration: 300 } : false;
    if (chart) {
      chart.data = wanted.data;
      chart.options = options;
      chart.update();
    } else chart = new window.Chart(canvas, { ...wanted, options });
  };
  const redraw = () => { if (chart && !dead) render(false); };
  const onTheme = () => {
    redraw();
    // With reduced motion every style change is a transition of 0.01 ms (base.css), so the new
    // type size of presentation mode can only be read a moment later.
    if (prefersReducedMotion()) setTimeout(redraw, 50);
  };
  document.addEventListener("themechange", onTheme);

  return {
    element,
    async draw() {
      fillTable();
      try {
        await loadLibrary();
        await document.fonts.ready;
        if (dead) return;
        if (isMissing) {
          box.replaceChildren(canvas);
          details.open = isMissing = false;
        }
        render(!chart);
      } catch (error) {
        console.error(error);
        if (isMissing) return; // it is said already, and the reader may have closed the table
        isMissing = details.open = true;
        box.replaceChildren(el("p", { class: "muted", role: "alert" }, "The chart could not be drawn. The table below has the same numbers."));
      }
    },
    /** Fit the picture to its box now, before the browser prints the page. */
    resize() { chart?.resize(); },
    destroy() {
      dead = true;
      document.removeEventListener("themechange", onTheme);
      chart?.destroy();
      element.remove();
    },
  };
}
