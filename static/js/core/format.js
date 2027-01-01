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
