// Step 2: the checks. One sentence says if the demo can start, then what to fix, then the rest.

import { callout, messagePanel } from "../../components/status.js";
import { icon } from "../../components/icons.js";
import { el, setBusy } from "../../core/dom.js";
import { plural } from "../../core/format.js";
import { post } from "./api.js";
import { needCard, showError } from "./blocks.js";
import { checkCard, installCheck } from "./checks.js";
import { runningChange } from "./change.js";
import { initHttpsFix } from "./httpsfix.js";
import { jobInTheWay } from "./jobs.js";
import { onHttpsFix } from "./actions.js";
import { createProgress } from "./progress.js";
import { currentStatus, hook, pageUrl, refreshStatus, show, takeQuery } from "./state.js";
import { blockingChecks, clockTime, findCheck, preflightVerdict, quietChecks, readableTimes, warningChecks } from "./words.js";

const quietIcon = (check) => (check.status === "pass" ? icon("check") : icon("info"));

function quietList(checks, isOpen) {
  if (!checks.length) return "";
  const passed = checks.filter((check) => check.status === "pass").length;
  const rest = checks.length - passed;
  const title = [passed && `${plural(passed, "check")} passed`, rest && `${rest} for information`].filter(Boolean).join(", ");
  return el("details", { class: "card gw-more gw-passed", open: isOpen }, el("summary", {}, title),
    el("ul", { class: "gw-rows gw-rows--grid" }, checks.map((check) => el("li", { class: check.status === "pass" ? "is-passed" : null },
      quietIcon(check), el("div", {}, el("p", { class: "gw-rows__title" }, check.title), el("p", { class: "small muted" }, readableTimes(check.detail)))))));
}

/** The policy that is on the gateway now, unless it is in the list of blocking checks or fine. */
function installNote(report) {
  const check = findCheck(report, "last_install");
  return check && check.status !== "pass" && !check.blocking ? installCheck(check) : "";
}

export function startPreflight() {
  const status = currentStatus();
  const runButton = document.getElementById("gw-pf-run");
  const verdict = hook("pf-verdict");
  if (!status.connected || !status.gateway) {
    verdict.replaceChildren(status.connected
      ? needCard("Choose a gateway first", "The checks are about one gateway.", pageUrl("connect"), "Choose a gateway")
      : needCard("Connect first", "The checks need the management server and the gateway of the demo.", pageUrl("connect"), "Go to Connect"));
    return;
  }

  let isRunning = false;
  let chosenPackage = "";

  const clearReport = () => {
    ["pf-verdict", "pf-error", "pf-install", "pf-blocking", "pf-warnings", "pf-passed"].forEach((name) => hook(name).replaceChildren());
    show(hook("pf-next"), false);
  };

  const notReported = (check) => check.id !== "last_install" || check.blocking;
  const renderReport = (report) => {
    clearReport();
    verdict.replaceChildren(messagePanel(preflightVerdict(report)));
    hook("pf-time").textContent = `Checked at ${clockTime(report.created_at)}`;
    hook("pf-install").replaceChildren(installNote(report));
    const tools = { report, onRunAgain: run, onPackage: (name) => { chosenPackage = name; run(); }, packageName: chosenPackage };
    hook("pf-blocking").replaceChildren(...blockingChecks(report).map((check) => checkCard(check, "bad", tools)));
    hook("pf-warnings").replaceChildren(...warningChecks(report).filter(notReported).map((check) => checkCard(check, "warn", tools)));
    hook("pf-passed").replaceChildren(quietList(quietChecks(report), report.ok && !warningChecks(report).length));
    runButton.textContent = "Run the checks again";
    show(hook("pf-next"));
    hook("pf-next-text").textContent = report.ok ? "" : "You can go on without the fix, but the demo will probably not work.";
    const next = document.getElementById("gw-pf-continue");
    next.textContent = report.ok ? "Continue to Configure" : "Continue anyway";
    next.classList.toggle("btn--primary", report.ok);
  };

  const follow = async (jobId) => {
    isRunning = true;
    setBusy(runButton, true);
    clearReport();
    const progress = createProgress("Checks");
    show(hook("pf-progress"));
    hook("pf-progress").replaceChildren(progress.element);
    try {
      const job = await progress.follow(jobId);
      if (job.status === "done") {
        show(hook("pf-progress"), false);
        renderReport(job.result.preflight);
      } else {
        showError(hook("pf-error"), job.error);
      }
    } catch (error) {
      showError(hook("pf-error"), error);
    } finally {
      isRunning = false;
      setBusy(runButton, false);
      await refreshStatus().catch(() => {});
    }
  };

  async function run() {
    if (isRunning || !setBusy(runButton, true)) return;
    hook("pf-error").replaceChildren();
    try {
      const { job } = await post("preflight", chosenPackage ? { package: chosenPackage } : {});
      setBusy(runButton, false);
      await follow(job.id);
    } catch (error) {
      setBusy(runButton, false);
      const running = jobInTheWay(error);
      if (running && running.kind === "preflight") await follow(running.id);
      else showError(hook("pf-error"), error);
    }
  }

  const httpsFix = initHttpsFix({ onDone: run });
  onHttpsFix(httpsFix.open);
  runButton.addEventListener("click", run);
  show(hook("pf-actions"));

  const { job } = status;
  const change = runningChange(status);
  const wantedFix = takeQuery("fix");
  const wantsRun = takeQuery("run") !== null;
  if (job && job.kind === "preflight" && job.status === "running") follow(job.id);
  else if (status.preflight && !wantsRun) {
    renderReport(status.preflight);
    if (status.web.preflight_outdated) verdict.append(callout("info", "These checks ran before the last change", el("p", {}, "AI Guard started a change after them. Run them again to see what is there now.")));
  }
  else if (wantsRun && !change) run();
  else verdict.replaceChildren(messagePanel({ tone: "neutral", icon: "off", title: "Not checked yet", text: `Run the checks to see if the demo works through ${status.gateway.name}. They only read.` }));
  if (change) httpsFix.resume(change);
  else if (wantedFix) httpsFix.open(wantedFix === "https-rule");
}
