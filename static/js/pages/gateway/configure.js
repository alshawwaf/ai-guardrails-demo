// Step 3: the key and the project, a few options, and the plan that is built from them.

import { callout } from "../../components/status.js";
import { emptyState } from "../../components/state.js";
import { el, qs, qsa, setBusy } from "../../core/dom.js";
import { GatewayError, post } from "./api.js";
import { enableLink, needCard, showError } from "./blocks.js";
import { apiCalls, changeList, planWarnings } from "./planview.js";
import { currentStatus, hook, pageUrl, refreshStatus, setPlanOutdated, show } from "./state.js";
import { isDemoPlan, keyWords, policySummary } from "./words.js";

const input = (id) => document.getElementById(id);
const valueOf = (id) => input(id).value.trim();

// ------------------------------------------------------------------ options

function readOptions() {
  const scope = input("gw-scope").value;
  return {
    profile_name: valueOf("gw-profile-name"), rule_name: valueOf("gw-rule-name"),
    scope: scope === "object" ? valueOf("gw-scope-object") : scope, track: input("gw-track").value,
    moderation: input("gw-moderation").checked, install: input("gw-install").checked,
    package: valueOf("gw-package"), lakera_project_id: valueOf("gw-project-id"),
  };
}

/** Put the options of the last plan back in the form. */
function restoreOptions(options) {
  const isObject = options.scope && !["client", "any"].includes(options.scope);
  if (options.profile_name) input("gw-profile-name").value = options.profile_name;
  if (options.rule_name) input("gw-rule-name").value = options.rule_name;
  if (options.track) input("gw-track").value = options.track;
  if (options.package) input("gw-package").value = options.package;
  if (options.scope) input("gw-scope").value = isObject ? "object" : options.scope;
  if (isObject) input("gw-scope-object").value = options.scope;
  input("gw-moderation").checked = Boolean(options.moderation);
  input("gw-install").checked = options.install !== false;
}

// ------------------------------------------------------------------ key

const usesSavedKey = () => Boolean(qs("input[name=gw-key-source][value=saved]:checked"));

function showKey(key) {
  const words = keyWords(key);
  hook("key-state").replaceChildren(...(words ? [
    callout(words.tone, words.title, el("p", {}, words.text), words.message && el("p", {}, words.message)),
    ...(key.warnings || []).map((warning) => callout("warn", null, el("p", {}, warning))),
  ] : []));
}

/** Must the key or the project be sent before the plan is built? */
function keyIsNew(key) {
  return !key || !key.masked_key || Boolean(valueOf("gw-lakera-key")) || valueOf("gw-project-id") !== key.project_id;
}

// ------------------------------------------------------------------ the page

export function startConfigure() {
  const status = currentStatus();
  const notice = hook("cfg-notice");
  if (!status.connected || !status.gateway) {
    notice.replaceChildren(status.connected
      ? needCard("Choose a gateway first", "The demo policy is built for one gateway.", pageUrl("connect"), "Choose a gateway")
      : needCard("Connect first", "The plan is built from what the management server has now.", pageUrl("connect"), "Go to Connect"));
    return;
  }
  show(hook("cfg-main"));
  if (!status.preflight) {
    notice.replaceChildren(callout("info", "The checks have not run yet", el("p", {}, "They say if the demo can work through this gateway. ", el("a", { href: pageUrl("preflight") }, "Go to Preflight"))));
  } else if (!status.preflight.ok) {
    notice.replaceChildren(callout("warn", "Preflight found something that blocks the demo",
      el("p", {}, "You can install the policy, but the demo will probably not work until that is fixed. ", el("a", { href: pageUrl("preflight") }, "Go to Preflight"))));
  }

  const form = hook("cfg-form");
  const buildButton = input("gw-plan-build");
  const checkButton = input("gw-key-check");
  const review = input("gw-plan-review");
  review.dataset.href = review.getAttribute("href");
  const facts = {
    address: (status.preflight && status.preflight.local_ip) || status.local_ip,
    gatewayPackage: status.gateway.policy_package,
  };
  let key = status.lakera;
  let hasPlan = false;
  let choseOtherKey = false; // the server still has the key of the earlier choice

  const describe = () => {
    show(hook("scope-object-group"), input("gw-scope").value === "object");
    show(hook("key-input-group"), !usesSavedKey());
    hook("cfg-defaults").textContent = policySummary(readOptions(), facts);
  };

  const showNoPlan = (title, text) => {
    hasPlan = false;
    setPlanOutdated(false);
    hook("plan-notes").replaceChildren();
    hook("plan-list").replaceChildren(emptyState(title, text));
    show(review, false);
  };

  const showPlan = (plan) => {
    hasPlan = true;
    setPlanOutdated(false);
    hook("plan-notes").replaceChildren(...planWarnings(plan));
    hook("plan-list").replaceChildren(changeList(plan), apiCalls(plan));
    show(review);
    enableLink(review, true);
    review.classList.add("btn--primary");
    buildButton.classList.remove("btn--primary");
  };

  const markStale = () => {
    if (!hasPlan) return;
    hasPlan = false;
    setPlanOutdated(true);
    hook("plan-notes").replaceChildren(callout("warn", "This plan is out of date", el("p", {}, "You changed something after it was built. Build the plan again, then approve it.")));
    enableLink(review, false);
    review.classList.remove("btn--primary");
    buildButton.classList.add("btn--primary");
  };

  const sendKey = async () => {
    hook("key-error").replaceChildren();
    const body = { project_id: valueOf("gw-project-id") };
    if (usesSavedKey()) body.use_saved = true;
    else body.api_key = valueOf("gw-lakera-key");
    try {
      const data = await post("lakera", body);
      input("gw-lakera-key").value = "";
      key = data.lakera;
      choseOtherKey = false;
      showKey(key);
      if (data.plan_cleared) showNoPlan("The earlier plan is gone", "It was built with another key or project. Build the plan again.");
      return true;
    } catch (error) {
      showError(hook("key-error"), error);
      return false;
    }
  };

  const buildPlan = async () => {
    const options = readOptions();
    if (!options.scope) {
      hook("cfg-options").open = true;
      input("gw-scope-object").focus();
      throw new GatewayError({ what: "Enter the name of the network object", state: "No plan was built." });
    }
    showPlan((await post("plan", { options })).plan);
    input("gw-cfg-plan-title").focus();
    await refreshStatus().catch(() => {});
  };

  checkButton.addEventListener("click", async () => {
    if (!setBusy(checkButton, true)) return;
    await sendKey();
    setBusy(checkButton, false);
  });

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!setBusy(buildButton, true)) return;
    hook("plan-error").replaceChildren();
    try {
      if ((!choseOtherKey && !keyIsNew(key)) || await sendKey()) await buildPlan();
    } catch (error) {
      showError(hook("plan-error"), error);
    } finally {
      setBusy(buildButton, false);
    }
  });

  // `input` covers typing, `change` the boxes and lists: the plan is out of date at once.
  const onEdit = () => { describe(); markStale(); };
  qsa("input, select", form).forEach((field) => field.addEventListener(["checkbox", "radio", "select-one"].includes(field.type) ? "change" : "input", onEdit));

  qsa("input[name=gw-key-source]", form).forEach((choice) => choice.addEventListener("change", () => { choseOtherKey = true; }));

  const plan = isDemoPlan(status.plan) ? status.plan : null;
  if (plan) restoreOptions(plan.options || {});
  if (!valueOf("gw-project-id") && key.project_id) input("gw-project-id").value = key.project_id;
  describe();
  showKey(key);
  if (plan) showPlan(plan);
  else showNoPlan("No plan yet", "The plan lists every change before anything is written.");
}
