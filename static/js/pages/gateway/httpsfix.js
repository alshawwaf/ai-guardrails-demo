// Turn on HTTPS Inspection from Preflight: build a plan, show it, ask, run it, check again.

import { callout } from "../../components/status.js";
import { loadingState } from "../../components/state.js";
import { el, prefersReducedMotion } from "../../core/dom.js";
import { errorDetail, post } from "./api.js";
import { approvalForm } from "./approval.js";
import { errorBlock } from "./blocks.js";
import { applyPlan, followChange } from "./change.js";
import { apiCalls, changeList, planWarnings, targetStrip } from "./planview.js";
import { createProgress } from "./progress.js";
import { hook, pageUrl, show } from "./state.js";
import { applyOutcome } from "./words.js";

/** @param {{onDone: () => void}} options onDone runs the checks again */
export function initHttpsFix({ onDone }) {
  const card = hook("pf-fix");
  const body = hook("pf-fix-body");
  const withRule = document.getElementById("gw-pf-fix-rule");
  let request = 0;
  let isChanging = false;

  const newPlanButton = (label) => el("div", {}, el("button", { class: "btn", type: "button", onclick: () => build() }, label));

  const showCard = () => {
    show(card);
    card.scrollIntoView({ behavior: prefersReducedMotion() ? "auto" : "smooth", block: "start" });
    document.getElementById("gw-pf-fix-title").focus({ preventScroll: true });
  };

  // The change has ended, or nobody knows how. A plan runs once: another try needs a new plan.
  const showEnd = ({ job, error }, plan, progress) => {
    isChanging = false;
    withRule.disabled = false;
    if (!job || job.status === "failed") {
      body.replaceChildren(errorBlock(job ? job.error : error), progress.element, newPlanButton("Build a new plan"));
      return;
    }
    const { tone, title } = applyOutcome(job.result.apply || {}, plan);
    body.replaceChildren(callout(tone, title, el("p", {}, "The checks run again now, to see if the gateway decrypts the traffic.")), progress.element);
    onDone();
  };

  const startChange = (progress) => {
    isChanging = true;
    withRule.disabled = true;
    body.replaceChildren(callout("info", "Approved. HTTPS Inspection is being turned on"), progress.element);
  };

  const showPlan = (plan) => {
    const errors = el("div", {});
    const progress = createProgress("HTTPS Inspection");
    const form = approvalForm(plan, { label: `Approve and turn on for ${plan.gateway}`, onApprove: async (approval) => {
      errors.replaceChildren();
      const end = await applyPlan(plan, approval, progress, () => startChange(progress));
      if (end.started) {
        showEnd(end, plan, progress);
      } else {
        errors.replaceChildren(errorBlock(end.error));
        form.unlock();
      }
    } });
    body.replaceChildren(targetStrip(plan), el("div", { class: "gw-columns gw-columns--even" },
      el("div", { class: "stack" }, changeList(plan), ...planWarnings(plan), apiCalls(plan)),
      el("div", { class: "stack gw-approve" }, el("h3", {}, "Your approval"), form.element, errors)));
  };

  async function build() {
    const mine = ++request;
    body.replaceChildren(loadingState("Building the plan. This only reads."));
    try {
      const { plan } = await post("plan", { template: "https-inspection", add_rule: withRule.checked });
      if (mine === request) showPlan(plan);
    } catch (error) {
      if (mine !== request) return;
      const detail = errorDetail(error);
      const actions = (detail.actions || []).filter((action) => !action.id.startsWith("https")); // this card is that action
      body.replaceChildren(errorBlock({ ...detail, actions }), newPlanButton("Try again"));
    }
  }

  withRule.addEventListener("change", () => { if (!isChanging) build(); });

  return {
    open(addRule) {
      if (!isChanging) {
        withRule.checked = Boolean(addRule);
        build();
      }
      showCard();
    },
    /** Another change runs already: follow it here when it is this one, else say where it is shown. */
    async resume(job) {
      if (job.label !== "HTTPS fix") {
        hook("pf-error").replaceChildren(callout("info", "A change is running on the gateway", el("a", { href: pageUrl("install") }, "See its progress on Approve and install")));
        return;
      }
      show(card);
      const progress = createProgress("HTTPS Inspection");
      startChange(progress);
      showEnd(await followChange(job.id, progress), null, progress);
    },
  };
}
