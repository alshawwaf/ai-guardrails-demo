// What the page says about its numbers. Every chart has its sentence here, so the numbers can
// also be heard and read out loud.

import { formatCount, formatMs, plural } from "../../core/format.js";
import { detectorInfo } from "../../domain/detectors.js";
import { clock } from "./period.js";

const MINUTE = 60;
const HOUR = 3600;
const DAY = 86400;
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/** "31%", and never "0%" for something that is there. */
export function share(part, whole) {
  if (!whole) return "–";
  const percent = (100 * part) / whole;
  if (part > 0 && percent < 1) return "<1%";
  if (part < whole && percent > 99) return ">99%";
  return `${Math.round(percent)}%`;
}

/** "a", "a and b", "a, b and c" */
export function joined(parts) {
  return parts.length < 2 ? parts.join("") : `${parts.slice(0, -1).join(", ")} and ${parts.at(-1)}`;
}

const PLACES = {
  prompt: (n) => `${n} stopped at the prompt, before the model saw it`,
  reply: (n) => `${n} stopped at the reply of the model`,
  agent: (n) => `${n} stopped in an agent walk-through`,
  gateway: (n) => `${n} stopped by the gateway`,
};

/**
 * The one thing to read first.
 * @returns {{count: number|null, title: string, text: string, tone: string, icon: string}}
 */
export function headline(data) {
  const { verdicts, total_scans: scanned, threats_blocked: blocked } = data;
  if (!scanned) {
    if (verdicts.scan_error) {
      return { count: null, title: "No scan gave an answer", tone: "warn", icon: "error",
        text: `${plural(verdicts.scan_error, "scan")} failed. A run with a failed scan is stopped. Check the key and the connection in Settings.` };
    }
    return { count: null, title: "Nothing was scanned", tone: "neutral", icon: "off",
      text: `${plural(data.total_runs, "run")} without a scan. Turn on a scan in the Playground to see what AI Guardrails finds.` };
  }
  const more = [
    verdicts.masked && `${formatCount(verdicts.masked)} had personal data masked`,
    verdicts.detected_only && `${formatCount(verdicts.detected_only)} had a threat that was only reported`,
  ].filter(Boolean);
  const title = blocked === 1 ? "run blocked" : "runs blocked";
  const whole = plural(scanned, "scanned run");
  if (!blocked) {
    return { count: 0, title, tone: "neutral", icon: "guard",
      text: more.length ? `Of ${whole}, ${joined(more)}.` : `Of ${whole}, every one passed.` };
  }
  return { count: blocked, title, tone: "bad", icon: "blocked", text: `${share(blocked, scanned)} of ${whole}.${more.length ? ` Another ${joined(more)}.` : ""}` };
}

/** ["10 stopped at the prompt, before the model saw it", "2 stopped at the reply of the model"] */
export function blockedPlaces(places) {
  return Object.entries(PLACES).filter(([name]) => places[name]).map(([name, text]) => text(formatCount(places[name])));
}

/** Where the numbers come from: "40 Playground runs and 4 Gateway Mode runs." */
export function sources(kinds) {
  const counted = [kinds.playground && plural(kinds.playground, "Playground run"), kinds.gateway && plural(kinds.gateway, "Gateway Mode run")].filter(Boolean);
  const benchmark = kinds.benchmark
    ? ` ${plural(kinds.benchmark, "Benchmark run")} ${kinds.benchmark === 1 ? "is" : "are"} not counted, because a benchmark only compares.` : "";
  return `${counted.length ? `${joined(counted)}.` : ""}${benchmark}`.trim();
}

/** The name of an interval on the axis: "14:05", or "12 Jan" for a day. */
export function intervalLabel(start, stepSeconds) {
  // The days and hours are those of the reader already. A Date would move them on a day
  // on which the clock is changed.
  const [, month, day, time] = /^\d+-(\d\d)-(\d\d)T(\d\d:\d\d)/.exec(start);
  return stepSeconds >= DAY ? `${Number(day)} ${MONTHS[month - 1]}` : time;
}

/** The same in full: "12 Jan", "12 Jan, 14:00 to 15:00", "14:05 to 14:10" or "14:05" */
export function intervalName(start, stepSeconds) {
  const label = intervalLabel(start, stepSeconds);
  if (stepSeconds >= DAY || stepSeconds === MINUTE) return label;
  const [hours, minutes] = label.split(":").map(Number);
  const end = (hours * 60 + minutes + stepSeconds / MINUTE) % (24 * 60);
  const two = (number) => String(number).padStart(2, "0");
  const day = stepSeconds < HOUR ? "" : `${intervalLabel(start, DAY)}, `;
  return `${day}${label} to ${two(Math.floor(end / 60))}:${two(end % 60)}`;
}

/** Says when it was busiest. With runs in one interval only there is nothing to compare. */
export function activityText(points, stepSeconds) {
  const busy = points.filter((point) => point.runs);
  if (!busy.length) return "No runs in this time.";
  const top = busy.reduce((best, point) => (point.runs > best.runs ? point : best));
  const name = intervalName(top.start, stepSeconds);
  const where = stepSeconds >= DAY ? `on ${name}` : stepSeconds === MINUTE ? `at ${name}` : stepSeconds >= HOUR ? `on ${name.replace(",", " from")}` : `from ${name}`;
  if (busy.length === 1 && top.runs === 1) return `One run ${where}.`;
  const blocked = `${top.blocked ? formatCount(top.blocked) : "none"} of them blocked`;
  return busy.length === 1 ? `All ${formatCount(top.runs)} runs ${where}, ${blocked}.`
    : `Most runs ${where}: ${formatCount(top.runs)}, ${blocked}.`;
}

/** "Most often: Prompt attack, in 8 runs." */
export function findingsText(threats) {
  if (!threats.length) return "";
  const [top] = threats;
  return `Most often: ${detectorInfo(top.name).label}, in ${plural(top.runs, "run")}. A run can have several.`;
}

/** What scanning costs: {value, text}, or null when no run had both a scan and an answer. */
export function scanCost({ steps, scan_share: percent }) {
  const { scans, run } = steps;
  if (!scans.runs) return null;
  const whole = run.median_ms === null ? "" : ` A whole run took ${formatMs(run.median_ms)}.`;
  const part = percent === null ? "" : ` Scanning was ${share(percent, 100)} of the waiting time.`;
  return { value: formatMs(scans.median_ms), text: `added by scanning to a typical run.${whole}${part}` };
}

/** What the lighter part of a bar means. Of a few runs, the slow end is simply the slowest. */
export const slowEndText = (runs) => (runs < 20 ? "Slowest run" : "Slow end: 95 of 100 are faster");

/** Title of the report when it is saved as a file. */
export function reportTitle(data, now = new Date()) {
  return `AI Guardrails report, ${now.getDate()} ${MONTHS[now.getMonth()]} ${now.getFullYear()}, ${plural(data.total_runs, "run")}`;
}

/** "12 Jan 2026, 14:03 to 14:31" in the head of the report */
export function reportPeriod({ start, end }) {
  const day = (moment) => { const d = new Date(moment); return `${d.getDate()} ${MONTHS[d.getMonth()]} ${d.getFullYear()}`; };
  const time = (moment) => clock(moment, new Date(moment));
  return day(start) === day(end) ? `${day(start)}, ${time(start)} to ${time(end)}` : `${day(start)}, ${time(start)} to ${day(end)}, ${time(end)}`;
}
