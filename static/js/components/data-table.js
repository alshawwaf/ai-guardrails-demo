// A table that is filled by code, with its loading, empty and error states, sorting, rows that
// open, and pagination.

import { el, qsa } from "../core/dom.js";
import { icon } from "./icons.js";
import { scrollBox } from "./scroll-box.js";
import { emptyState, errorState, loadingState } from "./state.js";

/** Sorted copy. Numbers by size, text by alphabet, missing values always last. */
export function sortRows(rows, valueOf, direction) {
  const sign = direction === "descending" ? -1 : 1;
  const missing = (value) => value === null || value === undefined || value === "";
  return [...rows].sort((rowA, rowB) => {
    const a = valueOf(rowA);
    const b = valueOf(rowB);
    if (missing(a) || missing(b)) return missing(a) - missing(b);
    if (typeof a === "number" && typeof b === "number") return sign * (a - b);
    return sign * String(a).localeCompare(String(b), "en", { numeric: true, sensitivity: "base" });
  });
}

/** Page numbers to offer, with null for a gap: 1 … 4 5 6 … 12 */
export function pageList(page, total) {
  const near = new Set([1, total, page - 1, page, page + 1].filter((n) => n >= 1 && n <= total));
  const out = [];
  for (const n of [...near].sort((a, b) => a - b)) {
    const last = out.at(-1);
    if (last && n - last === 2) out.push(n - 1);
    else if (last && n - last > 2) out.push(null);
    out.push(n);
  }
  return out;
}

/**
 * Columns: {key, label, render?: (row) => Node|string, value?: (row) => any, sortable?, align?: "num",
 *           size?: "fit"|"wide", opens?: true}
 * The column with `opens` gets the button that opens the row (onOpen). A click beside it opens the row
 * too, unless canOpen(row) is false. A table without such a column needs a button of its own for the keyboard.
 *
 * keepUnchanged is for a table that is refreshed while people use it: a row whose data is the same stays
 * in the page untouched, so a click that is under way is not lost. Only for rows that are drawn from
 * their own data alone.
 *
 * @param {{caption: string, columns: object[], rowKey: (row) => string, onOpen?: (row) => void, canOpen?: (row) => boolean,
 *   empty?: {title: string, text?: string, action?: Node}, keepUnchanged?: boolean}} settings
 */
export function createDataTable({ caption, columns, rowKey, onOpen, canOpen = () => true, empty = { title: "Nothing here yet" }, keepUnchanged = false }) {
  let rows = [];
  let sort = null; // {column, direction}
  let drawn = new Map(); // row key -> {data, node}, only with keepUnchanged

  const headers = columns.map((column) => el("th", { scope: "col", class: cellClass(column) },
    column.sortable
      ? el("button", { class: "table__sort", type: "button", onclick: () => sortBy(column) }, column.label, icon("up"))
      : column.label));
  const body = el("tbody");
  const table = el("table", { class: "table" }, el("caption", { class: "sr-only" }, caption), el("thead", {}, el("tr", {}, headers)), body);
  const notice = el("div");
  const element = scrollBox(caption, [table, notice]);

  const showNotice = (node) => {
    table.hidden = Boolean(node);
    notice.replaceChildren(...(node ? [node] : []));
  };
  const cell = (column, row) => {
    const value = column.value ? column.value(row) : row[column.key];
    const content = column.render ? column.render(row) : value ?? "–";
    return el("td", { class: cellClass(column) },
      column.opens && onOpen ? el("button", { class: "table__open", type: "button", onclick: () => onOpen(row) }, content) : content);
  };
  const renderRow = (row) => {
    const opens = Boolean(onOpen) && canOpen(row);
    const node = el("tr", { dataset: { key: rowKey(row) }, class: opens ? "is-open-able" : null }, columns.map((column) => cell(column, row)));
    if (opens) {
      node.addEventListener("click", (event) => {
        const selecting = String(window.getSelection()) !== "";
        if (!selecting && !event.target.closest("button, a, input, label")) onOpen(row);
      });
    }
    return node;
  };
  const rowNode = (row) => {
    const data = JSON.stringify(row);
    const old = drawn.get(rowKey(row));
    return old?.data === data ? old : { data, node: renderRow(row), key: rowKey(row) };
  };
  const render = () => {
    const focus = rememberFocus(body);
    const sorted = sort ? sortRows(rows, (row) => (sort.column.value ? sort.column.value(row) : row[sort.column.key]), sort.direction) : rows;
    if (keepUnchanged) {
      const next = sorted.map(rowNode);
      drawn = new Map(next.map((entry) => [entry.key, entry]));
      placeRows(body, next.map((entry) => entry.node));
    }
    else body.replaceChildren(...sorted.map(renderRow));
    focus?.();
    showNotice(rows.length ? null : emptyState(empty.title, empty.text, empty.action));
  };
  const sortBy = (column) => {
    const again = sort?.column === column && sort.direction === "ascending";
    sort = { column, direction: again ? "descending" : "ascending" };
    headers.forEach((header, i) => {
      if (columns[i] === column) header.setAttribute("aria-sort", sort.direction);
      else header.removeAttribute("aria-sort");
    });
    render();
  };

  return {
    element,
    setRows(next) {
      element.removeAttribute("aria-busy");
      rows = next;
      render();
    },
    /** Loading: a spinner the first time, later the old rows stay and turn pale. */
    setLoading() {
      element.setAttribute("aria-busy", "true");
      if (!rows.length) showNotice(loadingState());
    },
    /** Loading failed. Says so instead of showing an empty table. */
    setError(message, onRetry) {
      element.removeAttribute("aria-busy");
      showNotice(errorState("Could not load the data", message, onRetry));
    },
  };
}

// Puts the nodes in this order and removes the others, without touching a node that is already in its place.
function placeRows(body, nodes) {
  nodes.forEach((node, i) => {
    if (body.children[i] !== node) body.insertBefore(node, body.children[i] ?? null);
  });
  while (body.children.length > nodes.length) body.lastChild.remove();
}

const cellClass = (column) => [column.align === "num" && "is-num", column.size && `is-${column.size}`].filter(Boolean).join(" ") || null;

// A refresh replaces the rows. Put the focus back on the same control of the same row.
function rememberFocus(body) {
  const row = document.activeElement?.closest("tr[data-key]");
  if (!row || !body.contains(row)) return null;
  const controls = (node) => qsa("button, a, input", node);
  const index = controls(row).indexOf(document.activeElement);
  return () => {
    const same = [...body.children].find((node) => node.dataset.key === row.dataset.key);
    if (same) controls(same)[index]?.focus();
  };
}

/** @param {{onPage: (page: number) => void}} settings */
export function createPagination({ onPage }) {
  const summary = el("span");
  const pages = el("nav", { class: "pagination__pages", "aria-label": "Pages" });
  const element = el("div", { class: "pagination" }, summary, pages);

  const button = (content, page, props = {}) => el("button", { class: "btn btn--ghost btn--sm", type: "button", onclick: () => onPage(page), ...props }, content);
  return {
    element,
    /** @param {{page: number, totalPages: number, text: string}} state */
    update({ page, totalPages, text }) {
      summary.textContent = text;
      const total = Math.max(1, totalPages);
      const focused = pages.contains(document.activeElement) ? document.activeElement.getAttribute("aria-label") : null;
      pages.replaceChildren(
        button(icon("left"), page - 1, { "aria-label": "Previous page", disabled: page <= 1 }),
        ...pageList(page, total).map((n) => (n === null
          ? el("span", { "aria-hidden": "true" }, "…")
          : button(String(n), n, { "aria-label": `Page ${n}`, "aria-current": n === page ? "page" : null }))),
        button(icon("right"), page + 1, { "aria-label": "Next page", disabled: page >= total }));
      if (!focused) return;
      // The buttons are new: put the focus back, or on the current page when that button is gone or disabled.
      const same = qsa("button:not(:disabled)", pages).find((node) => node.getAttribute("aria-label") === focused);
      (same || pages.querySelector("[aria-current]"))?.focus();
    },
  };
}
