// Numbers and times as text.

const MISSING = "–";

export function formatMs(ms) {
  if (ms === null || ms === undefined || !Number.isFinite(Number(ms))) return MISSING;
  const value = Number(ms);
  if (value < 999.5) return `${Math.round(value)} ms`;
  return `${(value / 1000).toFixed(value < 9950 ? 1 : 0)} s`;
}

export function formatCount(value) {
  return value === null || value === undefined || !Number.isFinite(Number(value)) ? MISSING : Number(value).toLocaleString("en-US");
}

/** "1 log", "3 logs", "1,200 logs" */
export const plural = (count, one, many = `${one}s`) => `${formatCount(count)} ${Number(count) === 1 ? one : many}`;

export function shorten(text, max) {
  const chars = Array.from(text === null || text === undefined ? "" : String(text));
  return chars.length > max ? `${chars.slice(0, max - 1).join("").trimEnd()}…` : chars.join("");
}

const two = (number) => String(number).padStart(2, "0");
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/** "14:03:22" today, "12 Jan, 14:03" before that, with the year when it is another one. */
export function formatWhen(moment, now = new Date()) {
  const date = new Date(moment);
  if (!moment || Number.isNaN(date.getTime())) return MISSING;
  const clock = `${two(date.getHours())}:${two(date.getMinutes())}`;
  if (date.toDateString() === now.toDateString()) return `${clock}:${two(date.getSeconds())}`;
  const year = date.getFullYear() === now.getFullYear() ? "" : ` ${date.getFullYear()}`;
  return `${date.getDate()} ${MONTHS[date.getMonth()]}${year}, ${clock}`;
}

/** The local time for the name of a file: "2026-01-12-14-03-22" */
export const fileStamp = (date = new Date()) =>
  [date.getFullYear(), date.getMonth() + 1, date.getDate(), date.getHours(), date.getMinutes(), date.getSeconds()].map(two).join("-");

/** Day and time in full, for a tooltip or a list of facts. */
export function formatMoment(moment) {
  const date = new Date(moment);
  if (!moment || Number.isNaN(date.getTime())) return MISSING;
  return `${date.getDate()} ${MONTHS[date.getMonth()]} ${date.getFullYear()}, ${two(date.getHours())}:${two(date.getMinutes())}:${two(date.getSeconds())}`;
}
