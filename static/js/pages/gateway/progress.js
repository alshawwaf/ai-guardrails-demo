// The progress of one job: a bar, the time, the steps, and what to know when the connection is lost.

import { callout } from "../../components/status.js";
import { announce, el } from "../../core/dom.js";
import { stepList } from "./blocks.js";
import { followJob } from "./jobs.js";
import { refreshStatus } from "./state.js";

const clock = (ms) => {
  const seconds = Math.max(0, Math.floor(ms / 1000));
  return `${String(Math.floor(seconds / 60)).padStart(2, "0")}:${String(seconds % 60).padStart(2, "0")}`;
};

/** @returns {{element: HTMLElement, follow: (jobId: string) => Promise<object>, draw: (job: object) => void}} */
export function createProgress(label) {
  const bar = el("progress", { class: "progress", max: "100", value: "0", "aria-label": label });
  const time = el("span", { class: "num" }, "00:00");
  const notice = el("div", {});
  const steps = el("div", {});
  const element = el("div", { class: "stack" }, el("div", { class: "progress-row" }, bar, time), notice, steps);

  const draw = (job) => {
    bar.value = Number(job.progress) || 0;
    time.textContent = clock(job.elapsed_ms);
    steps.replaceChildren(stepList(job.steps));
  };

  const onConnection = (isConnected) => {
    if (isConnected) {
      notice.replaceChildren();
      announce("Connected again");
      return;
    }
    notice.replaceChildren(callout("warn", "Connection lost. Trying again",
      el("p", {}, "Work that the server has started does not stop when this page loses its connection. These are the last steps the page knows about.")));
  };

  const follow = (jobId) => {
    refreshStatus().catch(() => {}); // the line of steps shows what is running
    return followJob(jobId, { onUpdate: draw, onConnection });
  };
  return { element, draw, follow };
}
