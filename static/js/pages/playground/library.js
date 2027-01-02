// The scenario library: find a scenario, and read what to say before and after it.

import { el, qsa, uniqueId } from "../../core/dom.js";
import { plural } from "../../core/format.js";
import { readPref, writePref } from "../../core/store.js";
import { isPresenting } from "../../core/theme.js";
import { icon } from "../../components/icons.js";
import { nextIndex } from "../../components/menu.js";
import { emptyState } from "../../components/state.js";
import { filterScenarios, isNotCovered } from "./state.js";

const RUN_ALL = "run-all";
const ALL_NOTES = {
  say: "All scenarios go to AI Guardrails now, the harmless ones too. Stopping everything would be easy. Stopping only the attacks is the point.",
  after: "Open a row to show what was found, and why. A row that did not end as expected is worth a look too.",
};
// The note is written for the expected result. With another one it could say something that did not happen.
const PROBLEMS = {
  ended_otherwise: "This run ended in another way than the note expects. Read the result first.",
  changed: "You changed this scenario, so the note may not fit.",
};
const EXPECT = { block: ["blocked", "Block"], allow: ["check", "Pass"] };
const FILTERS = [["", "All"], ["block", "Attacks"], ["allow", "Harmless"]];

/** What the scenario should end with. Quiet on purpose: colours are for results. */
export function expectation(expect) {
  const [name, word] = EXPECT[expect] ?? ["help", "Not set"];
  return el("span", { class: "expect" }, icon(name), el("span", { class: "sr-only" }, "Expected: "), word);
}

// In presentation mode the audience reads along, so the notes start closed there.
const notesKey = () => (isPresenting() ? "notes_presenting" : "notes");
const notesOpen = () => (readPref(notesKey()) ?? (isPresenting() ? "off" : "on")) === "on";

/**
 * @param {HTMLElement} root
 * @param {{groups: object[], scenarios: object[], requirements: object, walkthroughs: object[]}} library
 * @param {{onSelect: (choice: {kind: "prompt"|"scenario"|"agent"|"all", item: object|null}) => void}} options
 */
export function createLibrary(root, library, { onSelect }) {
  const { groups, requirements } = library;
  const agents = { id: "agent-steps", title: "Agent, step by step", description: "A scripted agent, with a scan before every step" };
  const sections = [...groups, agents];
  // Everything that can be chosen: {key, kind, item}. The key is also the address of the page.
  const choices = [
    { key: "", kind: "prompt", item: null },
    { key: RUN_ALL, kind: "all", item: ALL_NOTES },
    ...library.scenarios.map((item) => ({ key: item.id, kind: "scenario", item })),
    ...library.walkthroughs.map((script) => ({ key: `agent-${script.id}`, kind: "agent", item: { ...script, group: agents.id, category: agents.title, prompt: script.description } })),
  ];
  let chosen = choices[0];
  let covers = null;
  let ran = false;
  let problem = null; // a key of PROBLEMS
  let query = "";
  let expect = "";

  // ---- list
  const listId = uniqueId("scenarios");
  const list = el("div", { class: "library__list", id: listId, role: "group", "aria-label": "Scenarios" });
  const count = el("p", { class: "sr-only", role: "status" });

  const entry = (choice) => el("button", {
    class: "scenario", type: "button", "aria-pressed": String(chosen === choice), dataset: { scenario: choice.key }, onclick: () => pick(choice),
  }, el("span", { class: "scenario__title" }, choice.item ? choice.item.title : "Your own prompt"), choice.item ? expectation(choice.item.expect) : icon("right"));

  const drawList = () => {
    const offered = choices.filter((choice) => choice.item?.group);
    const found = new Set(filterScenarios(offered.map((choice) => choice.item), { query, expect }));
    const shown = offered.filter((choice) => found.has(choice.item));
    const parts = sections.map((group) => {
      const mine = shown.filter((choice) => choice.item.group === group.id);
      const titleId = uniqueId("group");
      return mine.length > 0 && el("section", { class: "library__group", "aria-labelledby": titleId },
        el("h3", { class: "library__heading", id: titleId, title: group.description }, group.title), mine.map(entry));
    });
    const filtered = query || expect;
    list.replaceChildren(...[
      !filtered && entry(choices[0]),
      ...parts,
      !shown.length && emptyState("No scenario matches", "Use fewer words, or show all scenarios.",
        el("button", { class: "btn btn--sm", type: "button", onclick: clearFilter }, "Show all")),
    ].filter(Boolean));
    count.textContent = filtered ? `${plural(shown.length, "scenario")} found` : "";
  };

  const markSelected = () => {
    for (const button of qsa(".scenario", list)) button.setAttribute("aria-pressed", String(button.dataset.scenario === chosen.key));
    runAll.setAttribute("aria-pressed", String(chosen.kind === "all"));
  };
  const pick = (choice) => {
    chosen = choice;
    ran = false;
    markSelected();
    drawNotes();
    setOpen(false);
    onSelect(choice);
  };

  /** Bring a row into view. Not scrollIntoView: it would move the page as well. */
  const showRow = (key) => {
    const button = list.querySelector(`[data-scenario="${CSS.escape(key)}"]`);
    if (button) list.scrollTop += button.getBoundingClientRect().top - list.getBoundingClientRect().top - list.clientHeight / 2;
    return button;
  };

  list.addEventListener("keydown", (event) => {
    const buttons = qsa(".scenario", list);
    const next = nextIndex(event.key, buttons.indexOf(document.activeElement), buttons.length);
    if (next === null) return;
    event.preventDefault();
    buttons[next].focus();
  });

  // ---- search and filter
  const search = el("input", { class: "input", type: "search", placeholder: "Search scenarios", "aria-label": "Search scenarios", "aria-controls": listId, autocomplete: "off",
    oninput: () => { query = search.value; drawList(); },
    onkeydown: (event) => {
      // Down goes into the list, Enter takes the first scenario that was found.
      const first = list.querySelector(".scenario");
      if (!first || !(event.key === "ArrowDown" || (event.key === "Enter" && query.trim()))) return;
      event.preventDefault();
      if (event.key !== "Enter") { first.focus(); return; }
      first.click();
      search.value = query = ""; // the next scenario is the next one of all, not of what was found
      drawList();
      showRow(first.dataset.scenario)?.focus();
    } });
  const filters = FILTERS.map(([value, label]) => el("button", { class: "btn", type: "button", "aria-pressed": String(value === expect), onclick: () => setExpect(value) }, label));
  const setExpect = (value) => {
    expect = value;
    filters.forEach((button, i) => button.setAttribute("aria-pressed", String(FILTERS[i][0] === value)));
    drawList();
  };
  function clearFilter() {
    search.value = "";
    query = "";
    setExpect("");
    search.focus();
  }

  // ---- notes for the presenter
  const notesId = uniqueId("notes");
  const notes = el("div", { class: "notes", id: notesId });
  const notesButton = el("button", { class: "notes__toggle", type: "button", "aria-controls": notesId,
    onclick: () => { writePref(notesKey(), notesOpen() ? "off" : "on"); drawNotes(); } }, "Notes for the presenter", icon("chevron"));

  const drawNotes = () => {
    const open = notesOpen();
    notesButton.setAttribute("aria-expanded", String(open));
    notes.hidden = !open;
    const selected = chosen.item;
    if (!selected) {
      notes.replaceChildren(el("p", { class: "muted" }, "Choose a scenario to see what to say before and after it."));
      return;
    }
    const need = selected.requires && requirements[selected.requires];
    const note = (title, text, isNow) => text && el("div", { class: `note${isNow ? " is-now" : ""}` }, el("dt", {}, title), el("dd", {}, text));
    notes.replaceChildren(...[
      el("dl", { class: "notes__list" }, note("Say", selected.say, !ran), note("After", selected.after, ran)),
      ran && problem && el("p", { class: `notes__need${problem === "changed" ? "" : " is-missing"}` }, icon(problem === "changed" ? "info" : "alert"), el("span", {}, PROBLEMS[problem])),
      need && el("p", { class: `notes__need${isNotCovered(selected, covers) ? " is-missing" : ""}` }, icon(isNotCovered(selected, covers) ? "alert" : "info"),
        el("span", {}, isNotCovered(selected, covers) ? `The last scan shows that the policy does not look for this. ${need}` : need)),
    ].filter(Boolean));
  };
  document.addEventListener("themechange", drawNotes);

  // ---- on a small screen the list opens over its button
  const openButton = el("button", { class: "btn library__open", type: "button", "aria-controls": listId, onclick: () => setOpen(!root.classList.contains("is-open")) },
    icon("search"), "Choose a scenario");
  const runAllText = el("span", {}, "Run all");
  const runAll = el("button", { class: "btn btn--sm library__all", type: "button", "aria-pressed": "false", onclick: () => pick(choices[1]) }, icon("list"), runAllText);
  const setOpen = (open) => {
    root.classList.toggle("is-open", open);
    openButton.setAttribute("aria-expanded", String(open));
  };

  root.replaceChildren(
    el("div", { class: "library__head" },
      el("div", { class: "cluster cluster--between" }, el("h2", { id: "library-title" }, "Scenarios"), el("div", { class: "cluster" }, openButton, runAll)),
      el("div", { class: "library__find" },
        el("div", { class: "input-icon" }, icon("search"), search),
        el("div", { class: "segmented", role: "group", "aria-label": "Show" }, filters)),
      count),
    list,
    el("div", { class: "library__notes" }, notesButton, notes));
  setOpen(false);
  drawList();
  drawNotes();

  return {
    /** Select from code, for example from the address of the page. */
    select(key) {
      const choice = choices.find((candidate) => candidate.key && candidate.key === key);
      if (!choice) return false;
      pick(choice);
      showRow(key);
      return true;
    },
    /** The next (1) or the previous (-1) scenario of the list as it is filtered now. */
    step(by) {
      const keys = qsa(".scenario", list).map((button) => button.dataset.scenario).filter(Boolean);
      if (!keys.length) return;
      const at = keys.indexOf(chosen.key);
      const key = at < 0 ? keys.at(by > 0 ? 0 : -1) : keys[(at + by + keys.length) % keys.length];
      pick(choices.find((choice) => choice.key === key));
      showRow(key)?.focus({ preventScroll: true });
    },
    search() {
      setOpen(true);
      search.focus();
      search.select();
    },
    /** What the policy looks for, from the last scan; null when nobody knows. */
    setCovers(next) { covers = next; drawNotes(); },
    /** After a run the second note is the one to read. @param {"ended_otherwise"|"changed"|null} [why] it may not fit */
    setRan(next, why = null) { ran = next; problem = why; drawNotes(); },
    /** How far Run all is, on its button: "5 of 27", or null. */
    setProgress(text) { runAllText.replaceChildren(...(text ? [el("span", { class: "sr-only" }, "Run all: "), text] : ["Run all"])); },
  };
}
