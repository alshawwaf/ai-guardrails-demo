// Provider and model of a run. The choice can be kept as the default of this browser.

import { isSignedOut, messageOf } from "../../core/api.js";
import { el, uniqueId } from "../../core/dom.js";
import { latestOnly } from "../../core/poll.js";
import { readDefaultModel, writeDefaultModel } from "../../core/store.js";
import { createCombobox } from "../../components/combobox.js";
import { icon } from "../../components/icons.js";
import { toast } from "../../components/toast.js";
import { splitDetail } from "../../domain/messages.js";
import { loadModels } from "./calls.js";
import { chooseModel } from "./state.js";

/**
 * @param {{providers: object[], default: {provider: string, model: string}}} offer the answer of /api/providers
 * @param {{onChange: (choice: {provider: string, providerName: string, model: string}) => void}} options
 */
export function createModelPicker(offer, { onChange }) {
  const { providers } = offer;
  const find = (id) => providers.find((provider) => provider.id === id);
  const saved = readDefaultModel();
  let canKeep = false; // only a model that the provider really offers
  let provider = find(saved.provider) ?? find(offer.default.provider) ?? providers[0];

  const id = uniqueId("provider");
  const select = el("select", { class: "select", id, onchange: () => { provider = find(select.value); refresh(); } },
    [["Ready to use", true], ["Not set up yet", false]].map(([label, configured]) => {
      const group = providers.filter((option) => Boolean(option.configured) === configured);
      return group.length > 0 && el("optgroup", { label }, group.map((option) => el("option", { value: option.id }, option.name)));
    }));
  select.value = provider.id;

  const models = createCombobox({ label: "Model", placeholder: "No model", emptyText: "No model with this name", onChange: () => changed() });
  const message = el("div", { class: "model__message small", role: "status" });
  const keep = el("button", { class: "link-button small", type: "button", onclick: () => {
    if (writeDefaultModel(provider.id, models.value)) drawKeep();
    else toast("This browser does not allow the page to store a default.", "warning");
  } });

  const drawKeep = () => {
    const now = readDefaultModel(provider.id);
    const isDefault = now.provider === provider.id && now.model === models.value;
    keep.hidden = !models.value || !canKeep;
    keep.disabled = isDefault;
    keep.replaceChildren(isDefault ? icon("check") : "", isDefault ? "Your default" : "Make this the default");
  };
  const choice = () => ({ provider: provider.id, providerName: provider.name, model: models.value });
  const changed = () => {
    drawKeep();
    onChange(choice());
  };

  const showList = (names, text = "") => {
    const model = chooseModel(names, readDefaultModel(provider.id).model, provider.default_model);
    const all = names.length ? names : [model].filter(Boolean);
    models.setOptions(all.map((name) => ({ value: name, label: name })), model);
    models.value = model;
    models.setDisabled(!names.length);
    canKeep = names.length > 0;
    message.replaceChildren(text);
    changed();
  };

  // The list comes from the provider and can take seconds. Until then the known name is shown.
  const readList = latestOnly((signal, options) => loadModels(provider.id, { ...options, signal }));
  async function refresh(options = {}) {
    showList([], provider.configured ? "Reading the list of models." : "");
    if (!provider.configured) return;
    try {
      const list = await readList(options);
      if (!list) return; // another provider was chosen meanwhile
      if (list.state === "ready") showList(list.models, list.models.length ? "" : "This provider offers no model.");
      else failed(list.error?.message ?? "");
    } catch (error) {
      if (!isSignedOut(error)) failed(messageOf(error));
    }
  }
  const failed = (text) => {
    const { reason, detail } = splitDetail(text);
    showList([]);
    message.replaceChildren(`The list of models could not be read. ${reason} `, el("button", { class: "link-button", type: "button", onclick: () => refresh({ refresh: true }) }, "Try again"),
      detail ? el("details", { class: "more" }, el("summary", {}, "Details"), detail) : "");
  };

  const element = el("fieldset", { class: "run-group run-group--model" },
    el("legend", { class: "field__label" }, "Model"),
    el("div", { class: "model" }, el("label", { class: "sr-only", for: id }, "Provider"), select, models.element),
    el("div", { class: "model__foot" }, message, keep));

  return { element, start: refresh, get choice() { return choice(); } };
}
