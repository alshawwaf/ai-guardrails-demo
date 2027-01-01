// Step 4: what will change, the approval, the installation with its result, and the rollback points.

import { callout } from "../../components/status.js";
import { el } from "../../core/dom.js";
import { approvalForm } from "./approval.js";
import { apiCalls, changeList, errorBlock, factList, needCard, stepList } from "./blocks.js";
import { applyPlan, followChange, jobOfPlan, runningChange } from "./change.js";
import { createProgress } from "./progress.js";
import { resumeRollback, rollbackList } from "./rollback.js";
import { currentStatus, hook, onStatus, pageUrl, show } from "./state.js";
import { applyOutcome, blockingChecks, clockTime, enforcementOutcome, installParts, isDemoPlan } from "./words.js";

const link = (step, text) => el("p", {}, el("a", { href: pageUrl(step) }, text));

// ------------------------------------------------------------------ the result

function enforcementNote(check) {
  const words = enforcementOutcome(check);
  if (!words) return null;
  return callout(words.tone, words.title, el("p", {}, words.text),
    words.reasons.length > 0 && el("ul", {}, words.reasons.map((reason) => el("li", {}, reason))),
    words.error && errorBlock(words.error, { tone: "warn" }));
}

/** Warnings that repeat the title of a notice are left out. */
function otherWarnings(result, notices) {
  const said = notices.map((notice) => String(notice.what || "").replace(/\.$/, "")).filter(Boolean);
  return (result.warnings || []).filter((warning) => !said.some((text) => String(warning).startsWith(text)));
}

/** What a finished installation did, from the result of the job. */
function resultParts(result, error, plan) {
  const parts = [];
  if (error) {
    parts.push(errorBlock(error));
  } else {
    const { tone, title, text } = applyOutcome(result, plan);
    parts.push(callout(tone, title, el("p", {}, text)));
  }
  parts.push(factList([
    ["Policy on the gateway", installParts(result.install_status)],
    ["Rollback point", result.rollback_id],
    ["Approved by", [result.approver, result.approved_by].filter(Boolean).join(", signed in as ")],
    ["Approved at", clockTime(result.approved_at)],
  ]) || "");
  const notices = [...(result.notices || []), ...(!error && result.error ? [result.error] : [])];
  parts.push(...notices.map((notice) => errorBlock(notice, { tone: "warn" })));
  parts.push(...otherWarnings(result, notices).map((warning) => callout("warn", null, el("p", {}, warning))));
  parts.push(enforcementNote(result.enforcement) || "");
  return parts;
}

const demoLink = () => el("div", {}, el("a", { class: "btn btn--primary btn--lg", href: pageUrl("demo") }, "Start the demo"));

// ------------------------------------------------------------------ the page

export function startInstall() {
  const status = currentStatus();
  const notice = hook("inst-notice");
  let isBusy = Boolean(runningChange(status));

  const drawRollbacks = (latest) => {
    const points = latest.rollbacks || [];
    show(hook("rb-card"), Boolean(latest.connected) && points.length > 0);
    hook("rb-list").replaceChildren(rollbackList(points, { disabled: isBusy }));
  };

  if (!status.connected || !status.gateway) {
    notice.replaceChildren(status.connected
      ? needCard("Choose a gateway first", "A plan belongs to one gateway.", pageUrl("connect"), "Choose a gateway")
      : needCard("Connect first", "There is nothing to approve without a connection to the management server.", pageUrl("connect"), "Go to Connect"));
    return;
  }

  const showProgress = (title, parts, steps) => {
    show(hook("inst-progress"));
    hook("inst-progress-title").textContent = title;
    hook("inst-result").replaceChildren(...parts);
    hook("inst-steps").replaceChildren(steps);
  };
  const setBusyState = (busy) => {
    isBusy = busy;
    drawRollbacks(currentStatus());
  };

  const drawChanges = (plan) => {
    hook("inst-plan").replaceChildren(changeList(plan), ...(plan.warnings || []).map((warning) => callout("warn", null, el("p", {}, warning))), apiCalls(plan));
  };

  const startChange = (progress) => {
    setBusyState(true);
    show(hook("inst-main"), false);
    showProgress("Installing", [el("p", { class: "muted" }, "You can leave this page. The work goes on, and this page shows it again.")], progress.element);
    document.getElementById("gw-inst-progress-title").focus();
  };

  // Everything from here is drawn from the last status, so that a reload shows the same.
  const showEnd = ({ job, error }) => {
    setBusyState(false);
    draw(currentStatus());
    if (!job) showProgress("How it ended is not known", [errorBlock(error)], "");
    document.getElementById("gw-inst-progress-title").focus();
  };

  const drawApproval = (plan) => {
    const errors = el("div", {});
    const progress = createProgress("Installation");
    const form = approvalForm(plan, { label: "Approve and install", onApprove: async (approval) => {
      errors.replaceChildren();
      const end = await applyPlan(plan, approval, progress, () => startChange(progress));
      if (end.started) {
        showEnd(end);
      } else if (canStillApprove(currentStatus(), plan)) {
        errors.replaceChildren(errorBlock(end.error));
        form.unlock();
      } else {
        draw(currentStatus());
        notice.prepend(errorBlock(end.error));
      }
    } });
    const blockers = blockingChecks(currentStatus().preflight);
    hook("inst-approval").replaceChildren(
      blockers.length ? callout("warn", "The demo is still blocked", el("ul", {}, blockers.map((check) => el("li", {}, `${check.title}: ${check.detail}`))), link("preflight", "Fix it on Preflight")) : "",
      form.element, errors);
  };

  function draw(latest) {
    notice.replaceChildren();
    const plan = isDemoPlan(latest.plan) ? latest.plan : null;
    const job = plan && jobOfPlan(latest, plan);
    const canApprove = Boolean(plan) && canStillApprove(latest, plan);
    drawLastResult(latest, plan, job);
    show(hook("inst-main"), canApprove);
    if (!plan) {
      if (!hook("inst-progress").hidden) return;
      notice.append(needCard("No plan to approve", "Build the plan on Configure. It lists every change before anything is written.", pageUrl("configure"), "Go to Configure"));
      return;
    }
    if (canApprove) {
      drawChanges(plan);
      drawApproval(plan);
    }
  }

  /** The result of this plan, or of the last attempt that was refused because the server changed. */
  function drawLastResult(latest, plan, job) {
    const last = latest.last_apply || {};
    const isOwn = plan && last.plan_id === plan.plan_id && last.kind !== "rollback";
    show(hook("inst-progress"), false);
    if (job && job.status !== "running") {
      const result = (job.result && job.result.apply) || {};
      const failed = job.status === "failed";
      const parts = resultParts(result, failed ? job.error || { what: "The change did not complete" } : null, plan);
      if (result.installed) parts.push(demoLink());
      else if (latest.web.plan_applied) parts.push(link("configure", "Build a new plan on Configure to try again"));
      showProgress(failed ? "The installation stopped" : "Result", parts, el("details", { class: "gw-more" }, el("summary", {}, "Show the steps"), stepList(job.steps)));
    } else if (isOwn && isUndone(latest, last.rollback_id)) {
      showProgress("This plan was rolled back", [el("p", {}, "To install the demo policy again, build a new plan."), link("configure", "Go to Configure")], "");
    } else if (isOwn) {
      showProgress("Result", [...resultParts(last, last.error, plan), last.installed ? demoLink() : ""], "");
    } else if (plan && latest.web.plan_applied) {
      showProgress("This plan has already run", [el("p", {}, "A plan runs once. To change or install the demo policy again, build a new plan."), link("configure", "Go to Configure")], "");
    } else if ((latest.job || {}).kind === "apply" && ((latest.job || {}).error || {}).code === "web.plan_mismatch") {
      notice.append(errorBlock(latest.job.error, { tone: "warn" }));
    }
  }

  // A rollback from its dialog changes what this page says about the plan.
  const pointStates = (latest) => (latest.rollbacks || []).map((point) => `${point.id} ${point.status}`).join();
  let known = pointStates(status);
  onStatus((latest) => {
    drawRollbacks(latest);
    if (pointStates(latest) === known) return;
    known = pointStates(latest);
    if (!isBusy) draw(latest);
  });

  const change = runningChange(status);
  if (change && change.kind === "rollback") {
    draw(status);
    show(hook("inst-main"), false);
    resumeRollback(hook("rb-progress"), change).then(() => {
      setBusyState(false);
      draw(currentStatus());
    });
  } else if (change && change.label === "HTTPS fix") {
    notice.replaceChildren(callout("info", "HTTPS Inspection is being turned on", link("preflight", "See its progress on Preflight")));
  } else if (change) {
    const progress = createProgress("Installation");
    startChange(progress);
    followChange(change.id, progress).then(showEnd);
  } else {
    draw(status);
  }
}

/** Was this rollback point undone, all of it or a part? Then the plan is not what the gateway has. */
function isUndone(status, rollbackId) {
  const point = (status.rollbacks || []).find((item) => item.id === rollbackId);
  return Boolean(point) && /^roll/.test(point.status);
}

/** A plan runs once: not while it runs, and not after it was published or installed. */
function canStillApprove(status, plan) {
  const isCurrent = isDemoPlan(status.plan) && status.plan.plan_id === plan.plan_id;
  return isCurrent && !status.web.plan_applied && !runningChange(status);
}
