// The list of gateways on Connect, and the way to Preflight.

import { scrollBox } from "../../components/scroll-box.js";
import { pill } from "../../components/status.js";
import { emptyState } from "../../components/state.js";
import { el, setBusy, uniqueId } from "../../core/dom.js";
import { post } from "./api.js";
import { showError } from "./blocks.js";
import { hook, pageUrl, show } from "./state.js";

const isOn = (value) =>
  (value === true ? pill("On", { tone: "ok", icon: "check" }) : value === false ? pill("Off", { tone: "warn", icon: "alert" }) : el("span", { class: "muted" }, "Preflight checks it"));

function gatewayRow(gateway, isChosen, onChoose) {
  const id = uniqueId("gateway");
  return el("tr", { "aria-selected": isChosen ? "true" : null, onclick: () => document.getElementById(id).click() },
    el("td", { class: "is-fit" }, el("input", {
      type: "radio", name: "gw-pick", id, value: gateway.name, checked: isChosen,
      onclick: (event) => event.stopPropagation(), onchange: () => onChoose(gateway.name),
    })),
    el("th", { scope: "row" }, el("label", { for: id, onclick: (event) => event.stopPropagation() }, gateway.name, gateway.is_cluster && el("span", { class: "muted" }, " (cluster)"))),
    el("td", { class: "mono" }, gateway.ipv4 || ""),
    el("td", {}, gateway.release || gateway.version || "Not known"),
    el("td", {}, gateway.policy_package || "Not known"),
    el("td", {}, isOn(gateway.ai_security)),
    el("td", {}, isOn(gateway.https_inspection)));
}

const COLUMNS = ["Gateway", "Address", "Version", "Policy package", "AI Security", "HTTPS Inspection"];

const gatewayTable = (rows) => scrollBox("Gateways", el("table", { class: "table" },
  el("thead", {}, el("tr", {}, el("th", { scope: "col" }, el("span", { class: "sr-only" }, "Choose")), COLUMNS.map((name) => el("th", { scope: "col" }, name)))),
  el("tbody", {}, rows)));

/** The gateway chosen in this session, else the one set by the operator, else the first. */
function preselected(s, card) {
  const names = (s.gateways || []).map((gateway) => gateway.name);
  const preferred = (s.defaults && s.defaults.gateway) || card.dataset.defaultGateway;
  if (s.gateway && names.includes(s.gateway.name)) return s.gateway.name;
  if (names.includes(preferred)) return preferred;
  return names[0] || null;
}

export function initGatewayChoice() {
  const card = hook("gateways-card");
  const button = document.getElementById("gw-run-preflight");
  let chosen = null;

  const draw = (status) => {
    const connection = status.connection || {};
    const gateways = status.gateways || [];
    show(card, Boolean(status.connected));
    hook("gateways-title").textContent = connection.domain ? `Gateways in ${connection.domain}` : "Gateways";
    button.disabled = !chosen;
    button.textContent = chosen ? `Run preflight on ${chosen}` : "Run preflight";
    if (gateways.length) {
      hook("gateways-body").replaceChildren(gatewayTable(gateways.map((gateway) => gatewayRow(gateway, gateway.name === chosen, (name) => {
        chosen = name;
        draw(status);
        card.querySelector("input:checked").focus();
      }))));
    } else {
      const needsDomain = connection.server_type === "MDS" && !connection.domain;
      hook("gateways-body").replaceChildren(needsDomain
        ? emptyState("No domain is chosen", "Enter the domain above to see its gateways.")
        : emptyState("No gateways found", "This login sees no gateway or cluster on this server."));
    }
  };

  button.addEventListener("click", async () => {
    if (!chosen || !setBusy(button, true)) return;
    try {
      await post("gateway", { name: chosen });
      window.location.assign(pageUrl("preflight", "run=1"));
    } catch (error) {
      setBusy(button, false);
      showError(hook("gateway-error"), error);
    }
  });

  return { render: (status) => { chosen = preselected(status, card); draw(status); } };
}
