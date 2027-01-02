// The newest runs of the chosen time. Each one leads to its page.

import { detectorTag, verdictBadge } from "../../components/status.js";
import { el } from "../../core/dom.js";
import { formatMoment, formatMs, formatWhen, shorten } from "../../core/format.js";
import { providerLabel } from "../../domain/providers.js";
import { kindLabel, runUrl, scenarioTitle } from "../../domain/runs.js";
import { logsUrl } from "./links.js";

const TAGS_SHOWN = 2;

export function createLatest() {
  const list = el("ol", { class: "dash-runs" });
  const all = el("a", { class: "btn btn--sm" }, "Open in Logs");
  return {
    element: el("section", { class: "card card--flush dash-latest" },
      el("div", { class: "card__head" }, el("h2", { class: "dash-title" }, "Latest runs"), all), list),
    update(data, period) {
      all.href = logsUrl(period);
      list.replaceChildren(...data.recent_runs.map(row));
    },
  };
}

function row(run) {
  const names = run.attack_vectors;
  const scenario = scenarioTitle(run);
  return el("li", { class: "dash-run", dataset: { run: run.id } },
    el("time", { class: "dash-run__time", datetime: run.created_at, title: formatMoment(run.created_at) }, formatWhen(run.created_at)),
    el("span", { class: "dash-run__result" }, verdictBadge(run.verdict)),
    el("a", { class: "dash-run__prompt", href: runUrl(run.id) }, shorten(run.prompt, 200).trim() || "No text",
      scenario && el("span", { class: "dash-run__scenario" }, ` (scenario: ${scenario})`)),
    el("span", { class: "dash-run__tags" }, names.slice(0, TAGS_SHOWN).map(detectorTag),
      names.length > TAGS_SHOWN && el("span", { class: "muted small", title: names.slice(TAGS_SHOWN).join(", ") }, `+${names.length - TAGS_SHOWN}`)),
    el("span", { class: "dash-run__source" }, run.kind === "playground" ? run.model || (run.provider ? providerLabel(run.provider) : "Scan only") : kindLabel(run.kind)),
    el("span", { class: "dash-run__ms" }, formatMs(run.total_ms)));
}
