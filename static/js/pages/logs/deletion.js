// Deleting runs: first say exactly what goes and how many, then delete only that.

import { confirmDialog } from "../../components/dialog.js";
import { toast } from "../../components/toast.js";
import { api, isSignedOut, messageOf } from "../../core/api.js";
import { el } from "../../core/dom.js";
import { withinTime } from "../../core/patience.js";
import { formatCount, formatMoment, plural, shorten } from "../../core/format.js";
import { kindLabel } from "../../domain/runs.js";
import { describeFilters, filterParams, isFiltered } from "./query.js";

const WHAT_GOES = "The prompts, the replies and the recorded requests are deleted from this server. The Dashboard and the Benchmark page no longer count these runs. This cannot be undone.";

/** "57 from the Playground, 2 from the Benchmark" */
export const describeKinds = (counts) => Object.entries(counts)
  .map(([kind, count]) => `${formatCount(count)} from ${kind === "gateway" ? "" : "the "}${kindLabel(kind)}`).join(", ");

const failed = (error) => { if (!isSignedOut(error)) toast(messageOf(error), "error"); };

/** Ask, then delete one run. Resolves to true when it is gone. */
export async function deleteRun(run) {
  const yes = await confirmDialog({
    title: "Delete this run?",
    message: el("div", { class: "stack" },
      el("blockquote", { class: "logs-quote" }, shorten(run.prompt, 160), el("footer", {}, `${kindLabel(run.kind)}, ${formatMoment(run.created_at)}`)),
      el("p", {}, "This deletes 1 run with its prompt, its reply and the recorded requests. This cannot be undone.")),
    confirmLabel: "Delete 1 run",
  });
  if (!yes) return false;
  try {
    await api.delete(`/api/logs/${encodeURIComponent(run.id)}`);
    toast("1 run deleted.", "success");
    return true;
  } catch (error) {
    if (error.status === 404) {
      toast("This run was already deleted.", "info");
      return true;
    }
    failed(error);
    return false;
  }
}

/** Ask, then delete every run the filters show. Resolves to true when the list has to be loaded again. */
export async function deleteMatching(query) {
  const filters = filterParams(query);
  const filtered = isFiltered(query);
  let total;
  let all;
  let kinds;
  try {
    // Count now: the list on screen may be older.
    const [matching, every] = await withinTime((signal) => Promise.all([
      api.get("/api/logs", { params: { ...filters, per_page: 1 }, signal }),
      filtered ? api.get("/api/logs", { params: { per_page: 1 }, signal }) : null,
    ]));
    total = matching.pagination.total_logs;
    all = every ? every.pagination.total_logs : total;
    kinds = query.kind.length
      ? Object.fromEntries(Object.entries(matching.counts.kinds).filter(([kind]) => query.kind.includes(kind)))
      : matching.counts.kinds;
  } catch (error) {
    failed(error);
    return false;
  }
  if (!total) return true;
  const yes = await confirmDialog({
    title: filtered ? `Delete ${formatCount(total)} of ${plural(all, "run")}?` : `Delete all ${plural(all, "run")}?`,
    message: el("div", { class: "stack" },
      filtered && el("div", {}, el("p", {}, "These are the runs that match:"), el("ul", {}, describeFilters(query).map((line) => el("li", {}, line)))),
      el("p", {}, `${describeKinds(kinds)}.${filtered ? ` The other ${formatCount(all - total)} stay.` : ""}`),
      el("p", {}, WHAT_GOES)),
    confirmLabel: `Delete ${plural(total, "run")}`,
  });
  if (!yes) return false;
  try {
    // "expected": the server deletes nothing when another number matches by now.
    const params = new URLSearchParams({ ...filters, expected: total });
    const { deleted } = await api.delete(`/api/logs?${params}`);
    toast(`${plural(deleted, "run")} deleted.`, "success");
  } catch (error) {
    if (error.status === 409) toast("Nothing was deleted: the number of runs changed while the question was open. The list is up to date now. Try again.", "warning");
    else failed(error);
  }
  return true;
}
