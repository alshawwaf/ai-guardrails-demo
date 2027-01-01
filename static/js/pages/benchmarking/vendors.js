// The row of vendors: what each one is, whether it can scan, and whether it takes part.

import { icon } from "../../components/icons.js";
import { errorState, loadingState } from "../../components/state.js";
import { pill } from "../../components/status.js";
import { api, messageOf } from "../../core/api.js";
import { el, qs } from "../../core/dom.js";
import { scannersText } from "./results.js";

const STATES = {
  ready: { label: "Set up", tone: "ok", icon: "check" },
  not_set_up: { label: "Not set up", icon: "plug" },
  not_installed: { label: "Not installed", icon: "off" },
  off: { label: "Switched off", icon: "off" },
  no_models: { label: "Models not downloaded", tone: "warn", icon: "download" },
};

/**
 * @param {HTMLElement} root
 * @param {{onChange: () => void, openModels: () => void}} options onChange: the choice or the state changed
 */
export function createVendors(root, { onChange, openModels }) {
  const left = new Set(); // ids of the vendors that somebody took out
  let vendors = [];
  let kinds = {};
  let models = [];

  const setup = (vendor) => {
    if (vendor.setup === "models") {
      return vendor.state === "not_installed" ? null
        : el("button", { class: "btn btn--sm", type: "button", id: "open-models", onclick: openModels }, "Manage models");
    }
    return vendor.ready ? null : el("a", { class: "btn btn--sm", href: `/settings#${vendor.setup}` }, "Open Settings");
  };
  const covers = (vendor) => {
    const names = vendor.covers.map((id) => kinds[id]).filter(Boolean);
    return [
      el("dt", {}, names.length === Object.keys(kinds).length ? `Compared on all ${names.length} kinds of threats` : `Compared on ${names.length} of ${Object.keys(kinds).length} kinds of threats`),
      el("dd", {}, names.map((name, i) => (i ? name.toLowerCase() : name)).join(", "))];
  };
  const problem = (vendor) => {
    if (!vendor.ready) return el("p", { class: "vendor__note" }, `${vendor.reason}. Comparisons leave it out.`);
    if (vendor.setup !== "models") return null;
    const { tone, text } = scannersText(models);
    return el("p", { class: `vendor__note${tone ? ` tone-${tone} is-toned` : ""}` }, tone && icon("alert"), text);
  };
  const card = (vendor) => {
    const look = STATES[vendor.state] || STATES.not_set_up;
    const box = vendor.ready && el("input", { type: "checkbox", checked: !left.has(vendor.id), onchange: () => {
      if (box.checked) left.delete(vendor.id); else left.add(vendor.id);
      node.classList.toggle("is-out", !box.checked);
      onChange();
    } });
    const node = el("div", { class: `card card--tight vendor${vendor.ready ? "" : " is-unready"}${vendor.ready && left.has(vendor.id) ? " is-out" : ""}`, dataset: { vendor: vendor.id, state: vendor.state } },
      el("div", { class: "vendor__head" },
        el("h3", {}, vendor.ready ? el("label", { class: "check vendor__name" }, box, vendor.name) : vendor.name),
        pill(look.label, look)),
      el("p", { class: "vendor__about" }, vendor.about),
      el("dl", { class: "vendor__covers" }, covers(vendor)),
      el("p", { class: "vendor__about" }, vendor.note),
      el("div", { class: "vendor__foot" }, problem(vendor), setup(vendor)));
    return node;
  };
  const render = () => {
    const focused = document.activeElement?.id;
    root.replaceChildren(...vendors.map(card));
    showMethod(vendors);
    if (focused === "open-models") document.getElementById(focused)?.focus();
  };

  return {
    async load() {
      if (!vendors.length) root.replaceChildren(loadingState("Loading the vendors"));
      try {
        const [answer, status] = await Promise.all([api.get("/api/benchmark/vendors"), api.get("/api/models/status")]);
        vendors = answer.vendors;
        kinds = answer.threat_kinds;
        models = status;
        render();
      } catch (error) {
        root.replaceChildren(errorState("Could not load the vendors", messageOf(error), () => this.load()));
      }
      onChange();
    },
    /** Ids of the vendors that take part in the next run. */
    chosen: () => vendors.filter((v) => v.ready && !left.has(v.id)).map((v) => v.id),
    anyReady: () => vendors.some((v) => v.ready),
    get: (id) => vendors.find((v) => v.id === id),
    all: () => vendors,
    kindName: (id) => kinds[id] || "",
    kinds: () => Object.entries(kinds),
  };
}

/** What each vendor gets and when it counts as detected, so nobody has to take the table on trust. */
function showMethod(vendors) {
  const row = (label, key) => el("tr", {}, el("th", { scope: "row" }, label), vendors.map((vendor) => el("td", { dataset: { label: vendor.name } }, vendor[key])));
  qs("#method-vendors").replaceChildren(
    el("caption", { class: "sr-only" }, "What each vendor gets, and how its answer is read"),
    el("thead", {}, el("tr", {}, el("td", {}), vendors.map((vendor) => el("th", { scope: "col" }, vendor.name)))),
    el("tbody", {}, row("What it gets", "reads"), row("Counts as detected", "counts"), row("Its evidence", "scale")));
  qs("#method").hidden = false;
}
