// The result of one job, from the first scan to the finished table.

import { icon } from "../../components/icons.js";
import { callout } from "../../components/status.js";
import { toast } from "../../components/toast.js";
import { api, ApiError, isSignedOut, messageOf } from "../../core/api.js";
import { announce, el, qs, setBusy } from "../../core/dom.js";
import { formatWhen, plural } from "../../core/format.js";
import { latestOnly, poll } from "../../core/poll.js";
import { aboutKind, conversation, expectPill } from "./compose.js";
import { createComparison } from "./comparison.js";
import { createMatrix } from "./matrix.js";
import { headline } from "./results.js";

const ASK_EVERY = 700;

/**
 * onState tells whether a comparison is running, and whether the page shows another one meanwhile.
 * @param {{vendors: object, scenario: (id: string) => object, onState: (running: boolean, elsewhere?: boolean) => void}} options
 */
export function createResult({ vendors, scenario, onState }) {
  const section = qs("#result");
  const body = qs("#result-body");
  let view = null; // {id, update}
  let stopAsking = null;
  let followed = null; // id of the running job, which may not be the one in view

  const show = (job) => {
    if (view?.id !== job.id) {
      view = { id: job.id, ...(job.items.length === 1 ? oneInput(job) : manyInputs(job)) };
      body.replaceChildren(view.element);
      section.hidden = false;
    }
    view.update(job);
  };

  // ---- parts that both kinds of results have
  const frame = (job) => {
    const title = el("p", { class: "result__title" });
    const lead = el("p", { class: "card__lead" });
    const stop = el("button", { class: "btn", type: "button", onclick: async () => {
      if (!setBusy(stop, true)) return;
      try {
        await api.post(`/api/benchmark/runs/${job.id}/cancel`);
      } catch (error) {
        setBusy(stop, false);
        if (!isSignedOut(error)) toast(messageOf(error), "error");
      }
    } }, "Stop");
    const file = (format, label) => el("a", { class: "btn", href: `/api/benchmark/runs/${encodeURIComponent(job.id)}/export/${format}`, download: "" }, icon("download"), label);
    const files = el("div", { class: "cluster" }, file("csv", "CSV"), file("json", "JSON"));
    const bar = el("progress", { class: "progress result__bar", "aria-label": "Scans done", max: job.progress.total });
    const notices = el("div", { class: "result__notices" });
    const head = el("div", { class: "card__head result__head" }, el("div", { class: "result__text" }, title, lead), stop, files);
    return {
      head, bar, notices,
      update(next, heading, sentence) {
        const running = next.state === "running";
        title.textContent = heading;
        lead.textContent = sentence;
        stop.hidden = !running;
        files.hidden = running;
        bar.hidden = !running;
        bar.value = next.progress.done;
        notices.replaceChildren(...noticesFor(next));
      },
    };
  };
  const oneInput = (job) => {
    const item = job.items[0];
    const common = frame(job);
    const known = item.id && scenario(item.id);
    const comparison = createComparison({ job, item, vendors });
    const input = el("div", { class: "result__input" },
      el("div", { class: "cluster" }, el("span", { class: "field__label" }, item.title || "Your own text"), expectPill(item.expect), aboutKind(item, vendors)),
      el("p", { class: "result__prompt" }, item.prompt),
      known && conversationIsLonger(known) && el("details", { class: "sent" }, el("summary", {}, "The whole input"), conversation(known)));
    return {
      element: el("div", {}, common.head, common.bar, common.notices, input, comparison.element),
      update(next) {
        const running = next.state === "running";
        common.update(next, headline(next), running ? stopText(next, "The table fills in as the answers arrive.") : formatWhen(next.started_at));
        comparison.update(next, next.items[0]);
      },
    };
  };
  const manyInputs = (job) => {
    const common = frame(job);
    const matrix = createMatrix({ job, vendors, scenario });
    return {
      element: el("div", {}, common.head, common.bar, common.notices, matrix.element),
      update(next) {
        const used = next.vendors.filter((vendor) => vendor.state === "used").length;
        const size = `${plural(next.items.length, "scenario")}, ${plural(used, "vendor")}`;
        const { done, total } = next.progress;
        if (next.state === "running") common.update(next, `${done} of ${total} scans done`, stopText(next, size));
        else common.update(next, size, `${formatWhen(next.started_at)}. Select a number to see its scenarios, or a scenario to see the evidence.`);
        matrix.update(next);
      },
    };
  };

  // ---- following a job
  const follow = (id) => {
    stopAsking?.();
    followed = id;
    let lost = false;
    const ask = async () => {
      try {
        const job = await api.get(`/api/benchmark/runs/${encodeURIComponent(id)}`);
        if (stopAsking !== stop) return;
        lost = false;
        if (view?.id === id) show(job);
        if (job.state !== "running") finish(job);
      } catch (error) {
        if (isSignedOut(error) || stopAsking !== stop) return;
        if (error instanceof ApiError && error.status === 404) {
          leave();
          if (view?.id === id) body.replaceChildren(el("div", { class: "result__notices" }, callout("bad", "This comparison is gone", el("p", {}, "The app was restarted or the benchmarks were cleared. Run it again."))));
          onState(false);
        } else if (!lost) {
          lost = true;
          toast(`${messageOf(error)} The page keeps asking.`, "warning");
        }
      }
    };
    const stop = poll(ask, ASK_EVERY);
    stopAsking = stop;
  };
  const leave = () => {
    stopAsking?.();
    stopAsking = null;
    followed = null;
  };
  const finish = (job) => {
    leave();
    if (view?.id === job.id) announce(job.items.length === 1 ? headline(job) : "The comparison is finished.");
    else toast("The comparison that was running is finished. It is in the list of earlier ones.", "success");
    onState(false);
  };
  // Two clicks in the list: the slower answer must not replace the later choice.
  const load = latestOnly((signal, id) => api.get(`/api/benchmark/runs/${encodeURIComponent(id)}`, { signal }));
  const goTo = () => {
    section.scrollIntoView({ block: "start" });
    section.focus({ preventScroll: true });
  };

  return {
    /** Show a job that the server has just sent, and follow it until it ends. */
    start(job, { move = true } = {}) {
      load.cancel();
      remember(job.id);
      show(job);
      if (move) goTo();
      if (job.state === "running") follow(job.id);
      if (followed) onState(true, followed !== job.id);
    },
    /** Open a job by its id. */
    async open(id, options) {
      const job = await load(id);
      if (job) this.start(job, options);
    },
    /** Back to the job that is running, after looking at another one. */
    async openRunning() {
      if (followed) await this.open(followed);
    },
    close() {
      load.cancel();
      view = null;
      body.replaceChildren();
      section.hidden = true;
      remember(null);
    },
  };
}

const stopText = (job, otherwise) => (job.stopping ? "Stopping. Scans that are on their way still finish." : otherwise);
const conversationIsLonger = (known) => Boolean(known.documents.length || known.tools.length || known.reply || known.system_prompt_text);

/** What is wrong or missing in a job, in sentences. */
function noticesFor(job) {
  const out = [];
  const skipped = job.vendors.filter((vendor) => vendor.state === "not_set_up");
  if (skipped.length && job.items.length > 1) out.push(callout("info", `Not set up, so not in the table: ${skipped.map((vendor) => vendor.name).join(", ")}.`));
  if (job.state === "cancelled") out.push(callout("warn", "You stopped this comparison", el("p", {}, `${job.progress.done} of ${job.progress.total} scans were done. Inputs that not every vendor had finished are not saved.`)));
  if (job.state === "stopped") out.push(callout("bad", "This comparison is not complete", el("p", {}, `${job.problem} ${job.progress.done} of ${job.progress.total} scans were done.`)));
  if (job.state === "incomplete") out.push(callout("warn", "Some inputs are missing", el("p", {}, `${job.items.length} of ${job.inputs} inputs are saved. The others were stopped or deleted.`)));
  if (job.items.some((item) => item.saved === false)) out.push(callout("bad", "Not everything was saved", el("p", {}, "The server could not write some results to its database. Export this table if you need it.")));
  const failed = Object.entries(job.summary).filter(([, numbers]) => numbers.failed);
  if (job.items.length > 1 && job.state !== "running" && failed.length) {
    out.push(callout("warn", "Some scans failed", el("p", {}, `${failed.map(([id, numbers]) => `${job.vendors.find((v) => v.id === id).name}: ${numbers.failed} of ${job.items.length}`).join(". ")}. A failed scan is not counted as a miss.`)));
  }
  return out;
}

/** The address names the open comparison, so a reload shows it again. */
function remember(id) {
  const address = new URL(window.location.href);
  if (id) address.searchParams.set("run", id);
  else address.searchParams.delete("run");
  window.history.replaceState(null, "", address);
}
