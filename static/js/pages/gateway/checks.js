// One preflight check as a card: what is wrong, how to fix it, and the button that does it.

import { callout, pill } from "../../components/status.js";
import { el, setBusy, uniqueId } from "../../core/dom.js";
import { actionButton } from "./actions.js";
import { post } from "./api.js";
import { errorBlock, factList, fixSteps, quote } from "./blocks.js";
import { readableTimes } from "./words.js";

const serverSaid = (check) => check.server_said || (check.evidence || {}).server_said || null;
const evidence = (check) => factList(Object.entries(check.evidence || {}).filter(([name]) => name !== "server_said").map(([name, value]) => [name.replace(/[_-]/g, " "), String(value)]));

const details = (check) => {
  const facts = evidence(check);
  return facts && el("details", { class: "gw-more" }, el("summary", {}, "What was measured"), facts);
};

/** Paste the outbound CA, for a management server that does not give it. */
function outboundCaForm(onSaved) {
  const id = uniqueId("outbound-ca");
  const text = el("textarea", { class: "textarea textarea--mono", id, rows: "4", spellcheck: "false", placeholder: "-----BEGIN CERTIFICATE-----" });
  const file = el("input", { class: "gw-file", type: "file", accept: ".pem,.crt,.cer,text/plain", "aria-label": "Or choose a PEM file", onchange: async () => {
    if (file.files[0]) text.value = await file.files[0].text();
  } });
  const output = el("div", {});
  const button = el("button", { class: "btn", type: "button", onclick: async () => {
    if (!setBusy(button, true)) return;
    try {
      await post("outbound-ca", { ca_pem: text.value });
      onSaved();
    } catch (error) {
      output.replaceChildren(errorBlock(error));
    } finally {
      setBusy(button, false);
    }
  } }, "Trust this certificate");
  return el("details", { class: "gw-more" }, el("summary", {}, "Give the certificate by hand"), el("div", { class: "stack" },
    el("p", { class: "small" }, "In SmartConsole open the gateway, then HTTPS Inspection > Step 2: Export Certificate. Save it as PEM (Base-64) and paste it here. Only this app trusts it, until you disconnect."),
    el("div", { class: "field" }, el("label", { class: "field__label", for: id }, "Outbound CA of the gateway (PEM)"), text, file),
    el("div", {}, button), output));
}

/** Name the policy package when the checks could not find it. */
function packageForm(check, { packageName, onPackage }) {
  const id = uniqueId("package");
  const input = el("input", { class: "input", id, maxlength: "128", spellcheck: "false", value: packageName });
  return el("form", { class: "gw-row gw-row--end", novalidate: true, onsubmit: (event) => {
    event.preventDefault();
    onPackage(input.value.trim());
  } },
    el("div", { class: "field" }, el("label", { class: "field__label", for: id }, "Policy package"), input),
    el("button", { class: "btn", type: "submit" }, "Check with this package"));
}

/** The last policy installation on the gateway: a partial one leaves an older policy there. */
export function installCheck(check) {
  const tone = { fail: "bad", warn: "warn", pass: "ok" }[check.status] || "info";
  return callout(tone, check.title, el("p", {}, readableTimes(check.detail)), quote(serverSaid(check), "Messages of the installation"),
    check.status !== "pass" && fixSteps(check.fix), details(check));
}

/**
 * @param {object} check
 * @param {"bad"|"warn"} tone blocking or warning
 * @param {{onRunAgain: () => void, onPackage: (name: string) => void, packageName: string}} tools
 */
export function checkCard(check, tone, tools) {
  const output = el("div", {});
  const action = check.web_action && actionButton(check.web_action, output, tools.onRunAgain);
  const asksForCa = (check.web_action || {}).id === "outbound_ca";
  if (action && tone === "bad") action.classList.add("btn--primary");
  return el("section", { class: `card stack gw-check tone-${tone}`, dataset: { check: check.id } },
    el("div", { class: "cluster" }, pill(tone === "bad" ? "Blocks the demo" : "Warning", { tone, icon: tone === "bad" ? "blocked" : "alert" }), el("h2", { class: "gw-check__title" }, check.title)),
    el("p", {}, readableTimes(check.detail)),
    quote(serverSaid(check)),
    fixSteps(check.fix),
    el("div", { class: "cluster" }, action, el("button", { class: "btn", type: "button", onclick: tools.onRunAgain }, "Check again")),
    output,
    asksForCa && outboundCaForm(tools.onRunAgain),
    check.id === "package" && packageForm(check, tools),
    details(check));
}
