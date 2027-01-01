// The pane "Default model": a provider, and one of its models. The field offers the models the
// provider has, and takes any other name as it is typed.

import { createCombobox } from "../../components/combobox.js";
import { isSignedOut, messageOf } from "../../core/api.js";
import { el } from "../../core/dom.js";
import { loadModels } from "../playground/calls.js";
import { modelHelp } from "./words.js";

const AZURE = "azure";

/**
 * @param {HTMLFormElement} form
 * @returns {{load: () => void, choose: (service: string) => void}} load() reads the models of the chosen provider. It asks that
 *   provider, so it is called when the pane is opened and not before
 */
export function createDefaultModel(form) {
  const provider = form.elements.default_llm_provider;
  const plain = form.elements.default_llm_model;
  const field = plain.closest(".field");
  const help = document.getElementById("default_llm_model-help");
  const note = document.getElementById("default-model-note");
  const saved = { provider: provider.value, model: plain.defaultValue };
  const lists = new Map(); // provider -> the answer, or a promise of it
  let isOpen = false;

  const combobox = createCombobox({ label: "Model", value: plain.value, emptyText: "Not in the list. The name is used as you type it.", onChange: changed });
  const { input } = combobox;
  for (const name of ["id", "name", "aria-describedby"]) input.setAttribute(name, plain.getAttribute(name));
  input.setAttribute("value", saved.model); // what "changed" is compared with
  input.value = plain.value;
  plain.replaceWith(combobox.element);

  // Before the component puts the chosen value back: what was typed is the value.
  combobox.element.addEventListener("blur", () => {
    const typed = input.value.trim();
    if (typed === combobox.value) return;
    offer(typed);
    combobox.value = typed;
    changed();
  }, true);

  /** Only a list that was read is kept. After a failure the next visit to the pane asks again. */
  const isKept = (list) => Boolean(list) && (list.isLoading || list.state === "ready");
  const choice = () => provider.selectedOptions[0];
  const id = () => provider.value.toLowerCase();

  function changed() {
    describe();
    input.dispatchEvent(new Event("change", { bubbles: true }));
  }

  /** The list, with a name that is not in it. */
  function offer(own = combobox.value) {
    const list = lists.get(id());
    const names = [...(list?.models ?? [])];
    if (own && !names.includes(own)) names.unshift(own);
    combobox.setOptions(names.map((name) => ({ value: name, label: name })));
  }

  function describe() {
    const { service, model: standard = "" } = choice().dataset;
    const name = choice().textContent.trim();
    const isAzure = id() === AZURE;
    field.hidden = isAzure;
    note.hidden = !isAzure;
    if (isAzure) {
      note.replaceChildren(`Azure OpenAI answers with its deployment${standard ? `, ${standard}` : ""}. Change it under `,
        el("a", { href: `#${service}` }, "Azure OpenAI"), ".");
      return;
    }
    input.placeholder = standard;
    const list = lists.get(id());
    help.textContent = modelHelp({ name, standard, typed: combobox.value, list: list?.models ? list : null, error: list?.failed });
  }

  async function load() {
    isOpen = true;
    const wanted = id();
    describe();
    if (wanted === AZURE || !choice().dataset.service || isKept(lists.get(wanted))) return;
    lists.set(wanted, { isLoading: true });
    try {
      const answer = await loadModels(wanted);
      lists.set(wanted, answer);
    } catch (error) {
      if (isSignedOut(error)) return;
      lists.set(wanted, { failed: messageOf(error) });
    }
    if (id() === wanted) {
      offer();
      describe();
    }

  }

  provider.addEventListener("change", () => {
    // A model belongs to its provider.
    const model = provider.value === saved.provider ? saved.model : "";
    combobox.value = model;
    offer(model);
    combobox.value = model;
    if (isOpen) load();
    else describe();
  });

  offer();
  describe();
  return {
    load,
    /** Choose the provider that is set up in the pane `service`. Nothing is saved yet. */
    choose(service) {
      const option = [...provider.options].find((candidate) => candidate.dataset.service === service);
      if (!option) return;
      provider.value = option.value;
      provider.dispatchEvent(new Event("change", { bubbles: true }));
    },
  };
}
