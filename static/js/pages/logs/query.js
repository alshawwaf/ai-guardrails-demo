// What the page asks for: the filters, the order and the page. All of it is in the address, so
// a filtered view survives a reload and can be sent to somebody.

import { formatWhen } from "../../core/format.js";
import { providerLabel } from "../../domain/providers.js";
import { detectorInfo } from "../../domain/detectors.js";
import { KIND_IDS, kindLabel } from "../../domain/runs.js";
import { VERDICT_IDS, verdictInfo } from "../../domain/verdicts.js";

export const RESULT_IDS = [...VERDICT_IDS, "unknown"];
export const TIME_SPANS = { "1h": "Last hour", "24h": "Last 24 hours", "7d": "Last 7 days", "30d": "Last 30 days" };
export const PAGE_SIZES = [20, 50, 100];
const SORT_KEYS = ["time", "duration", "verdict", "kind", "provider", "model", "prompt"];
const TEXTS = ["q", "provider", "model", "attack_vector"];
const LONGEST_TEXT = 200; // the server refuses more

export const NO_FILTERS = Object.freeze({
  q: "", verdict: [], kind: [], provider: "", model: "", attack_vector: "", range: "", since: "", start_date: "", end_date: "",
});
const DEFAULTS = Object.freeze({ ...NO_FILTERS, sort: "-time", page: 1, per_page: PAGE_SIZES[0] });

const isDay = (text) => /^\d{4}-\d{2}-\d{2}$/.test(text) && !Number.isNaN(Date.parse(text))
  && new Date(text).toISOString().startsWith(text); // 2026-02-31 is not a day
/** A moment as the API takes it, without milliseconds. "" for anything else. */
export function readMoment(text) {
  const time = /^\d{4}-\d{2}-\d{2}T/.test(text) ? Date.parse(text) : NaN;
  return Number.isNaN(time) ? "" : `${new Date(time).toISOString().slice(0, 19)}Z`;
}
const oneOf = (values, allowed) => allowed.filter((value) => values.includes(value));

/** The query of an address. Values that do not exist are dropped, as if they were not there. */
export function readQuery(search) {
  const params = new URLSearchParams(search);
  const get = (name) => (params.get(name) || "").trim();
  const query = { ...DEFAULTS };
  for (const name of TEXTS) query[name] = get(name).slice(0, LONGEST_TEXT);
  query.attack_vector ||= get("filter").slice(0, LONGEST_TEXT); // links of older versions
  query.verdict = oneOf(get("verdict").split(","), RESULT_IDS);
  query.kind = oneOf(get("kind").split(","), KIND_IDS);
  if (Object.hasOwn(TIME_SPANS, get("range"))) query.range = get("range");
  else if (readMoment(get("since"))) query.since = readMoment(get("since")); // one demo, from the Dashboard
  else for (const name of ["start_date", "end_date"]) if (isDay(get(name))) query[name] = get(name);
  if (SORT_KEYS.includes(get("sort").replace(/^-/, ""))) query.sort = get("sort");
  if (/^[1-9]\d{0,6}$/.test(get("page"))) query.page = Number(get("page"));
  if (PAGE_SIZES.includes(Number(get("per_page")))) query.per_page = Number(get("per_page"));
  return query;
}

const isDefault = (name, value) => String(value) === String(DEFAULTS[name]);

/** The address of a query, without what is not set: "" or "?verdict=blocked". */
export function writeQuery(query) {
  const params = new URLSearchParams();
  for (const name of Object.keys(DEFAULTS)) {
    if (!isDefault(name, query[name])) params.set(name, String(query[name]));
  }
  const text = params.toString().replaceAll("%2C", ",");
  return text && `?${text}`;
}

/** The start of a day here, as a moment. The server may be in another time zone. */
function startOfDay(day, plusDays = 0) {
  const [year, month, date] = day.split("-").map(Number);
  return new Date(year, month - 1, date + plusDays).toISOString();
}

/** The filters as the API takes them. */
export function filterParams(query) {
  const params = {};
  for (const name of Object.keys(NO_FILTERS)) if (!isDefault(name, query[name])) params[name] = String(query[name]);
  if (query.since) {
    params.start_date = query.since;
    delete params.since;
  }
  if (query.start_date) params.start_date = startOfDay(query.start_date);
  if (query.end_date) params.end_date = startOfDay(query.end_date, 1);
  return params;
}

export const listParams = (query) => ({ ...filterParams(query), sort: query.sort, page: query.page, per_page: query.per_page });
export const isFiltered = (query) => Object.keys(NO_FILTERS).some((name) => !isDefault(name, query[name]));

/** The filters in words: ["Result: Blocked", "Time: last 24 hours"] */
export function describeFilters(query) {
  const days = query.start_date === query.end_date ? query.start_date
    : [query.start_date && `from ${query.start_date}`, query.end_date && `to ${query.end_date}`].filter(Boolean).join(" ");
  return [
    query.q && `Text: “${query.q}”`,
    query.verdict.length && `Result: ${query.verdict.map((id) => verdictInfo(id).label).join(", ")}`,
    query.kind.length && `Source: ${query.kind.map(kindLabel).join(", ")}`,
    query.provider && `Provider: ${providerLabel(query.provider)}`,
    query.model && `Model: ${query.model}`,
    query.attack_vector && `Detector: ${detectorInfo(query.attack_vector).label}`,
    query.since && `Time: since ${formatWhen(query.since)}`,
    (query.range || days) && `Time: ${query.range ? TIME_SPANS[query.range].toLowerCase() : days}`,
  ].filter(Boolean);
}

/**
 * What the newest answer means for the list on screen: how many runs are new, or that it changed.
 * The totals alone miss new runs when others left the list, as with "Last hour". With
 * `newestFirst`, the runs on top that were not there before are new.
 */
export function compareLists(shown, latest, { newestFirst = false } = {}) {
  const known = latest.ids.findIndex((id) => shown.ids.includes(id));
  const onTop = newestFirst && known > 0 ? known : 0;
  const added = Math.max(latest.total - shown.total, onTop);
  if (added > 0) return { added, changed: true };
  const same = added === 0 && shown.ids.join() === latest.ids.join();
  return { added: 0, changed: !same };
}
