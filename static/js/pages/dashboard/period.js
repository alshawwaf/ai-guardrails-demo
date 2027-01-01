// The time the page is about: one of four ranges, or everything since a moment, which is how a
// presenter shows one demo without the runs before it. It is in the address, and the start of
// the demo is kept in this browser.

import { readPref, writePref } from "../../core/store.js";
import { formatWhen } from "../../domain/runs.js";
import { readMoment } from "../logs/query.js";

export const RANGES = Object.freeze({ "1h": "1 hour", "24h": "24 hours", "7d": "7 days", "30d": "30 days" });
const LONG_NAMES = Object.freeze({ "1h": "in the last hour", "24h": "in the last 24 hours", "7d": "in the last 7 days", "30d": "in the last 30 days" });
const DEFAULT_RANGE = "24h";
const DEMO_START = "dashboard_demo_start";
const HOURS = 3600000;
const A_DEMO_LASTS = 24 * HOURS; // afterwards the page opens with the last 24 hours again
const LONGEST = 30 * 24 * HOURS; // the API refuses more

const isWithin = (moment, length, now) => Boolean(moment) && now - Date.parse(moment) < length;

/** The start of the last demo while it can still be shown, or "". */
export function savedStart(now = Date.now(), from = undefined) {
  const start = readMoment(readPref(DEMO_START, from) || "");
  return isWithin(start, LONGEST, now) ? start : "";
}

/** Start a demo now: {since}. */
export function startDemo(now = Date.now(), to = undefined) {
  const since = readMoment(new Date(now).toISOString());
  writePref(DEMO_START, since, to);
  return { since };
}

/** {range} or {since}. An address wins, then a demo of today, then the last 24 hours. */
export function readPeriod(search, { now = Date.now(), from = undefined } = {}) {
  const params = new URLSearchParams(search);
  const range = params.get("range") || "";
  if (Object.hasOwn(RANGES, range)) return { range };
  const since = readMoment(params.get("since") || "");
  if (isWithin(since, LONGEST, now)) return { since };
  const demo = savedStart(now, from);
  return isWithin(demo, A_DEMO_LASTS, now) ? { since: demo } : { range: DEFAULT_RANGE };
}

export const writePeriod = (period) => `?${new URLSearchParams(period)}`;

/** What to ask the API for. Its days and hours are then those of this browser. */
export const periodParams = (period, now = new Date()) => ({ ...period, utc_offset: -now.getTimezoneOffset() });

/** "in the last 24 hours" or "since 14:03" */
export function describePeriod(period) {
  return period.since ? `since ${clock(period.since)}` : LONG_NAMES[period.range];
}

/** "14:03" today, with the day before that. */
export const clock = (moment, now = new Date()) => formatWhen(moment, now).replace(/^(\d\d:\d\d):\d\d$/, "$1");
