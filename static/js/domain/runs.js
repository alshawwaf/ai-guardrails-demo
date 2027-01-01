// Saved runs in words: where a run comes from, when it was, and what its verdict means there.

const KINDS = Object.freeze({ playground: "Playground", gateway: "Gateway Mode", benchmark: "Benchmark" });

export const KIND_IDS = Object.freeze(Object.keys(KINDS));

export function kindLabel(kind) {
  if (Object.hasOwn(KINDS, String(kind))) return KINDS[kind];
  return kind ? String(kind) : "Unknown";
}

/** The address of the page of one run. */
export const runUrl = (id) => `/runs/${encodeURIComponent(id)}`;

const two = (number) => String(number).padStart(2, "0");
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/** "14:03:22" today, "12 Jan, 14:03" before that, with the year when it is another one. */
export function formatWhen(moment, now = new Date()) {
  const date = new Date(moment);
  if (!moment || Number.isNaN(date.getTime())) return "–";
  const clock = `${two(date.getHours())}:${two(date.getMinutes())}`;
  if (date.toDateString() === now.toDateString()) return `${clock}:${two(date.getSeconds())}`;
  const year = date.getFullYear() === now.getFullYear() ? "" : ` ${date.getFullYear()}`;
  return `${date.getDate()} ${MONTHS[date.getMonth()]}${year}, ${clock}`;
}

/** Day and time in full, for a tooltip or a list of facts. */
export function formatMoment(moment) {
  const date = new Date(moment);
  if (!moment || Number.isNaN(date.getTime())) return "–";
  return `${date.getDate()} ${MONTHS[date.getMonth()]} ${date.getFullYear()}, ${two(date.getHours())}:${two(date.getMinutes())}:${two(date.getSeconds())}`;
}

// The sentences of domain/verdicts.js speak of AI Guardrails and the playground.
const TEXTS = {
  gateway: {
    blocked: "The gateway stopped this prompt.",
    passed: "The gateway inspected this prompt and let it through.",
    not_scanned: "The gateway did not look inside this connection.",
    model_error: "The request did not get an answer through the gateway.",
  },
  benchmark: {
    detected_only: "At least one product found a threat. A benchmark only compares, it stops nothing.",
    passed: "Every product that was asked found nothing.",
    scan_error: "At least one product did not finish its scan, and none found a threat.",
  },
};

/** The sentence under a verdict, or undefined for the one every verdict has. */
export function verdictText({ kind, verdict }) {
  if (!verdict) return "The saved data does not say how this run ended.";
  return TEXTS[kind]?.[verdict];
}
