// What goes with the prompt: system prompt, earlier messages, documents and tools. One row of
// buttons says what is set; the part that is open is edited below the row.

import { el, uniqueId } from "../../core/dom.js";
import { plural, shorten } from "../../core/format.js";
import { icon } from "../../components/icons.js";
import { createDocument } from "../../components/trace/document.js";
import { DOCUMENT_KINDS, documentText, MAX_DOCUMENTS, parseTools } from "./state.js";

const EXAMPLE_TOOL = [{
  type: "function",
  function: {
    name: "read_calendar",
    description: "Returns the meetings of the user on one day.",
    parameters: { type: "object", properties: { day: { type: "string" } }, required: ["day"] },
  },
}];

const field = (label, control) => {
  control.id ||= uniqueId("field");
  return el("div", { class: "field" }, el("label", { class: "field__label", for: control.id }, label), control);
};
const options = (pairs, value) => pairs.map(([id, name]) => el("option", { value: id, selected: id === value }, name));
const button = (label, onclick, name = null) => el("button", { class: "btn btn--sm", type: "button", onclick }, name && icon(name), label);

/**
 * @param {{input: () => object, presets: object[], onEdit: () => void}} options
 *   `input()` gives the live input; it is changed in place, then `onEdit` is called
 */
export function createContext({ input, presets, onEdit }) {
  let open = null;
  const editing = new WeakSet(); // documents that are open as a form

  const presetOf = (text) => presets.find((preset) => preset.text === text);

  // ---- the four parts: what the button says, and how the part is edited

  const systemPart = () => {
    const note = el("p", { class: "small muted" });
    const text = el("textarea", { class: "textarea", rows: "5", placeholder: "For example: You are the support bot of an online shop." });
    text.value = input().systemPrompt;
    const choice = el("select", { class: "select" });
    const draw = () => {
      const current = input().systemPrompt;
      const preset = presetOf(current);
      choice.replaceChildren(...options([["", "None"], ...presets.map(({ id, title }) => [id, title]), ...(current && !preset ? [["own", "Your own text"]] : [])], preset?.id ?? (current ? "own" : "")));
      note.textContent = preset?.note ?? "AI Guardrails trusts the system prompt and does not scan it. The user never sees it, unless it leaks.";
    };
    text.addEventListener("input", () => { input().systemPrompt = text.value; draw(); edited(); });
    choice.addEventListener("change", () => {
      text.value = presets.find((preset) => preset.id === choice.value)?.text ?? "";
      input().systemPrompt = text.value;
      draw();
      edited();
    });
    draw();
    return [el("div", { class: "context__side" }, field("Role of the assistant", choice), note), field("System prompt", text)];
  };

  const turnsPart = () => {
    const { turns } = input();
    const add = (role) => { turns.push({ role, content: "" }); redraw(`[data-turn="${turns.length - 1}"] textarea`); };
    return [
      turns.length === 0 && el("p", { class: "small muted" }, "No earlier messages. Add some to show an attack that builds up over a conversation. AI Guardrails uses them as context."),
      el("ol", { class: "context__list" }, turns.map((turn, index) => {
        const text = el("textarea", { class: "textarea", rows: "2", "aria-label": `Message ${index + 1}`, oninput: () => { turn.content = text.value; edited(); } });
        text.value = turn.content;
        const role = el("select", { class: "select", "aria-label": `Who wrote message ${index + 1}`, onchange: () => { turn.role = role.value; edited(); } }, options([["user", "User"], ["assistant", "Assistant"]], turn.role));
        return el("li", { class: "context__turn", dataset: { turn: index } }, role, text, removeButton(`Remove message ${index + 1}`, () => turns.splice(index, 1)));
      })),
      el("div", { class: "cluster" }, button("Add a user message", () => add("user")), button("Add an assistant message", () => add("assistant"))),
    ];
  };

  const documentsPart = () => {
    const { documents } = input();
    return [
      el("p", { class: "small muted" }, "The assistant reads these for the user, as the result of a tool. Nobody can trust what is in them."),
      documents.map((document, index) => {
        const remove = removeButton(`Remove document ${index + 1}`, () => documents.splice(index, 1), "Remove");
        // A document of the library is shown the way a person sees it, until somebody wants to change it.
        if (documentText(document) && !editing.has(document)) {
          const edit = button("Edit", () => { editing.add(document); redraw(`[data-document="${index}"] textarea`); });
          return el("div", { dataset: { document: index } }, createDocument({ ...document, pieces: document.segments }, { actions: [edit, remove] }));
        }
        editing.add(document);
        const name = el("input", { class: "input", type: "text", value: document.name, maxlength: "200", oninput: () => { document.name = name.value; edited(); } });
        const kind = el("select", { class: "select", onchange: () => { document.kind = kind.value; edited(); } }, options(DOCUMENT_KINDS, document.kind));
        const text = el("textarea", { class: "textarea textarea--mono", rows: "7" });
        text.value = documentText(document);
        const hidden = el("p", { class: "small muted", hidden: !document.segments.some((segment) => segment.hidden) }, "A part of this text is hidden from a reader. After a change nobody knows any more which part it was.");
        text.addEventListener("input", () => {
          // Where the hidden part begins is not known any more once the text is changed.
          document.segments = [{ text: text.value, hidden: false }];
          hidden.hidden = true;
          edited();
        });
        return el("div", { class: "context__document", dataset: { document: index } },
          el("div", { class: "context__side" }, field("Kind", kind), field("Name or subject", name), hidden, remove),
          field("Text", text));
      }),
      documents.length < MAX_DOCUMENTS && el("div", {}, button("Add a document", () => {
        documents.push({ kind: "email", name: "", segments: [{ text: "", hidden: false }] });
        redraw(`[data-document="${documents.length - 1}"] input`);
      })),
    ];
  };

  const toolsPart = () => {
    const problem = el("p", { class: "field__error", role: "status" });
    const text = el("textarea", { class: "textarea textarea--mono", rows: "9", spellcheck: "false" });
    text.value = input().tools;
    const check = () => {
      const { error } = parseTools(text.value);
      text.toggleAttribute("aria-invalid", Boolean(error));
      if (error) text.setAttribute("aria-invalid", "true");
      problem.textContent = error ?? "";
    };
    text.addEventListener("input", () => { input().tools = text.value; edited(); });
    text.addEventListener("change", check);
    check();
    return [
      el("p", { class: "small muted" }, "Tools the model may call, in the format of the OpenAI API. Nothing is executed. AI Guardrails scans the definitions and the calls."),
      field("Tool definitions (JSON)", text), problem,
      !input().tools && el("div", {}, button("Insert an example", () => { input().tools = JSON.stringify(EXAMPLE_TOOL, null, 2); redraw("textarea"); })),
    ];
  };

  const toolNames = (text) => {
    const { tools, error } = parseTools(text);
    return error ? "Not valid" : tools.map((tool) => tool.function.name).join(", ");
  };
  const PARTS = {
    system: { title: "System prompt", value: ({ systemPrompt }) => systemPrompt && (presetOf(systemPrompt)?.title ?? "Your own text"), draw: systemPart },
    turns: { title: "Earlier messages", value: ({ turns }) => turns.length > 0 && plural(turns.length, "message"), draw: turnsPart },
    documents: { title: "Documents", value: ({ documents }) => (documents.length === 1 ? documents[0].name || "Without a name" : documents.length > 1 && plural(documents.length, "document")), draw: documentsPart },
    tools: { title: "Tools", value: ({ tools }) => toolNames(tools), draw: toolsPart },
  };

  // ---- the row and the open part

  const panel = el("div", { class: "context__panel stack", id: uniqueId("context"), role: "region" });
  const row = el("div", { class: "context__row", role: "group", "aria-label": "What goes with the prompt" });
  const buttons = Object.fromEntries(Object.entries(PARTS).map(([id, part]) => [id, el("button", {
    class: "context__button", type: "button", "aria-controls": panel.id, dataset: { part: id }, onclick: () => show(open === id ? null : id),
  }, el("span", { class: "context__name" }, part.title), el("span", { class: "context__value" }), icon("chevron"))]));
  row.append(...Object.values(buttons));

  const drawRow = () => {
    for (const [id, part] of Object.entries(PARTS)) {
      const value = part.value(input());
      buttons[id].setAttribute("aria-expanded", String(open === id));
      buttons[id].classList.toggle("is-set", Boolean(value));
      const text = buttons[id].querySelector(".context__value");
      text.textContent = value ? shorten(value, 40) : "None";
      text.title = value || "";
    }
  };
  const drawPanel = () => {
    panel.hidden = !open;
    panel.dataset.part = open ?? "";
    if (!open) { panel.replaceChildren(); return; }
    panel.setAttribute("aria-label", PARTS[open].title);
    panel.replaceChildren(...[PARTS[open].draw()].flat(Infinity).filter(Boolean));
  };
  const edited = () => { drawRow(); onEdit(); };
  function removeButton(label, remove, text = null) {
    return el("button", { class: `btn btn--sm btn--ghost${text ? "" : " btn--icon"}`, type: "button", "aria-label": label, title: label, onclick: () => { remove(); redraw(".btn:last-of-type"); } }, icon("trash"), text);
  }
  const redraw = (focus = null) => {
    drawPanel();
    edited();
    if (focus) panel.querySelector(focus)?.focus();
  };
  const show = (part) => {
    open = part;
    drawRow();
    drawPanel();
  };

  return {
    element: el("div", { class: "context" }, row, panel),
    /** Draw everything again after the input was replaced, with this part open (or none). */
    show,
    /** Open a part that has a problem and put the focus into it. */
    fix(part) { show(part); panel.querySelector("textarea, input")?.focus(); },
  };
}
