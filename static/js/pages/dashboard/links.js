// Links from a number to the runs it counts.

import { readQuery, writeQuery } from "../logs/query.js";

const COUNTED_KINDS = ["playground", "gateway"]; // benchmark runs are in Logs, but not in these numbers

/** @param {{range?: string, since?: string}} period @param {object} filters of Logs, such as {verdict: ["blocked"]} */
export function logsUrl(period, filters = {}) {
  return `/logs${writeQuery({ ...readQuery(""), kind: COUNTED_KINDS, ...period, ...filters })}`;
}
