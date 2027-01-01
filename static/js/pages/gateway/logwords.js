// The log, an error and the session as plain text, for the page and for the clipboard. No browser needed.

import { clockTime, planName, preflightVerdict, rollbackState } from "./words.js";

const fieldValue = (value) => (typeof value === "object" ? JSON.stringify(value) : String(value));

/** The fields of a log line as [name, value], without the empty ones. */
export const logFields = (record) => Object.entries(record.fields || {})
  .filter(([, value]) => ![null, undefined, ""].includes(value) && !(Array.isArray(value) && !value.length))
  .map(([name, value]) => [name, fieldValue(value)]);

/** One log line as text, the way the log file has it. */
export function logText(record) {
  const fields = logFields(record).map(([name, value]) => `${name}=${value}`).join(" ");
  return [record.ts, String(record.level || "").toUpperCase(), record.component, record.msg, fields].filter(Boolean).join("  ");
}

/** An error with all its parts, one under the other. */
export function errorText(detail) {
  const fix = [detail.fix || []].flat().filter(Boolean);
  return [
    detail.what, detail.why && `Why: ${detail.why}`, detail.server_said && `The server said:\n${detail.server_said}`,
    fix.length > 0 && `What to do:\n${fix.map((step, index) => `${index + 1}. ${step}`).join("\n")}`,
    detail.state && `State: ${detail.state}`, detail.code && `Error code: ${detail.code}`, detail.at && `Time: ${detail.at}`,
    detail.log_file && `Log: ${detail.log_file}${detail.log_line ? `, line ${detail.log_line}` : ""}`,
  ].filter(Boolean).join("\n");
}

/** What this session is connected to and what it did: [name, value]. */
export function sessionFacts(status) {
  const connection = status.connection || {};
  const gateway = status.gateway || {};
  const open = (status.rollbacks || []).filter((point) => rollbackState(point).canRollBack);
  return [
    ["Management server", status.connected ? `${connection.server}:${connection.port}` : "Not connected"],
    ["Domain", connection.domain],
    ["Management version", connection.release && `${connection.release}, API ${connection.api_version}`],
    ["Gateway", gateway.name && [gateway.name, gateway.ipv4, gateway.release || gateway.version].filter(Boolean).join(", ")],
    ["Policy package", gateway.policy_package],
    ["Address of this server", status.local_ip],
    ["Preflight", status.preflight ? `${preflightVerdict(status.preflight).title}, checked at ${clockTime(status.preflight.created_at)}${(status.web || {}).preflight_outdated ? ", before the last change" : ""}` : status.connected && "Not run"],
    ["Demo policy", (status.demo_policy || {}).text],
    ["Open rollback points", status.connected && (open.map((point) => `${point.id} (${planName(point.template)}: ${rollbackState(point).label})`).join(", ") || "None")],
    ["AI Guard version", status.version],
  ].filter(([, value]) => value);
}
