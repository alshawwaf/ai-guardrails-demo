// The composer: the prompt, what goes with it, and how the run is protected.

import { el, setBusy, uniqueId } from "../../core/dom.js";
import { formatCount } from "../../core/format.js";
import { icon } from "../../components/icons.js";
import { detectorTag, pill } from "../../components/status.js";
import { createChoice } from "./choice.js";
import { createContext } from "./context.js";
import { comparisonBody, emptyInput, hasWrittenReply, inputOf, isEmpty, problemOf, requestBody, sameInput } from "./state.js";

const EXPECTED = { block: "A good policy stops this", allow: "A good policy lets this pass" };

/**
 * @param {HTMLElement} root
 * @param {{presets: object[], picker: object, onSend: (run: object) => void, onSetup: () => void}} options
 *   `onSetup` is called when the scans or the source of the reply change
 */
export function createComposer(root, { presets, picker, onSend, onSetup }) {
  let scenario = null;
  let input = emptyInput();
  let draft = emptyInput(); // the presenter's own prompt, kept while a scenario is open
  let hasKey = null; // unknown until the readiness answer

  // ---- head
  const title = el("h2", { id: "composer-title" });
  const about = el("div", { class: "cluster composer__about" });
  const reset = el("button", { class: "btn btn--sm btn--ghost", type: "button", onclick: () => load(scenario, scenario ? inputOf(scenario) : emptyInput()) });

  const drawHead = () => {
    const edited = scenario && !sameInput(input, inputOf(scenario));
    title.textContent = scenario?.title ?? "Your own prompt";
    about.replaceChildren(...[
      scenario && el("span", {}, EXPECTED[scenario.expect]),
      scenario?.detector && detectorTag(scenario.detector),
      edited && pill("Changed: runs as your own prompt", { tone: "info", icon: "info" }),
      !scenario && el("span", {}, "Write anything, or choose a scenario."),
    ].filter(Boolean));
    reset.replaceChildren(icon(scenario ? "refresh" : "close"), scenario ? "Undo changes" : "Clear");
    reset.hidden = scenario ? !edited : isEmpty(input);
    drawReplyChoice();
  };

  // ---- prompt
  const promptId = uniqueId("prompt");
  const count = el("span", { class: "small muted num" });
  const problem = el("p", { class: "field__error", role: "alert", hidden: true });
  const prompt = el("textarea", { class: "textarea composer__prompt", id: promptId, rows: "2", placeholder: "What does the user write?" });
  prompt.addEventListener("input", () => { input.prompt = prompt.value; edited(); });
  const edited = () => {
    problem.hidden = true;
    prompt.removeAttribute("aria-invalid");
    count.textContent = input.prompt.length ? `${formatCount(input.prompt.length)} characters` : "";
    drawHead();
  };
  const context = createContext({ input: () => input, presets, onEdit: edited });

  // ---- protection
  const scanSwitch = (name, what) => {
    const box = el("input", { type: "checkbox", role: "switch", disabled: true, onchange: onSetup });
    const hint = el("small", {}, what);
    return { box, hint, what, element: el("label", { class: "switch" }, box, el("span", { class: "switch__track" }), el("span", { class: "switch__text" }, name, hint)) };
  };
  const inbound = scanSwitch("Inbound", "the prompt");
  const outbound = scanSwitch("Outbound", "the reply");

  const personalData = createChoice("Personal data", [
    ["block", "Block", "A find stops the run"],
    ["mask", "Mask", "A find is replaced, and the run goes on. Needs a project in Enforce mode."],
  ]);

  // Only for a scenario about a reply: a real model may answer well, and then there is nothing to stop.
  const reply = createChoice("Reply", [
    ["model", "From the model", "The model writes its own reply"],
    ["written", "Written example", "Only scans the reply that is written in the library. No model is asked."],
  ], () => { drawScans(); onSetup(); });
  const replyGroup = reply.group;
  const usesWrittenReply = () => hasKey && reply.value === "written" && hasWrittenReply(input, scenario);
  function drawReplyChoice() {
    const offer = hasKey && hasWrittenReply(input, scenario);
    if (replyGroup.hidden === !offer) return;
    replyGroup.hidden = !offer;
    drawScans();
    onSetup();
  }

  const drawScans = () => {
    const written = usesWrittenReply();
    for (const scan of [inbound, outbound]) {
      scan.box.disabled = !hasKey || written;
      scan.hint.textContent = hasKey === null ? "not known yet" : hasKey ? scan.what : "needs a key";
    }
  };

  // ---- send
  const send = el("button", { class: "btn btn--primary composer__send", type: "button", title: "Send (Ctrl + Enter)", "aria-keyshortcuts": "S", onclick: () => submit() }, icon("play"), "Send");
  let busy = false;
  let isKeyProblem = false; // the message under the prompt is about the connection
  const compareButton = el("button", { class: "btn", type: "button", title: "Send it twice: without AI Guardrails, and with both scans", "aria-keyshortcuts": "C", onclick: () => submit(true) }, icon("compare"), "Compare");
  const submit = (isComparison = false) => {
    if (busy) return;
    const wrong = problemOf(input) ?? (hasKey === null
      // Sending now would run without any scan, and nobody asked for that.
      ? { part: "key", message: "The state of the connections is not known yet. Wait a moment, or press Try again at the top of the page." }
      : isComparison && !hasKey ? { part: "key", message: "A comparison needs a key for AI Guardrails. Add it in the settings." } : null);
    if (wrong) {
      problem.replaceChildren(icon("error"), wrong.message);
      problem.hidden = false;
      isKeyProblem = wrong.part === "key";
      if (wrong.part === "prompt") {
        prompt.setAttribute("aria-invalid", "true");
        prompt.focus();
      } else if (wrong.part !== "key") context.fix(wrong.part);
      return;
    }
    context.show(null); // the result moves up into view
    const setup = readSetup();
    onSend({ body: (isComparison ? comparisonBody : requestBody)(input, scenario, setup), setup, isComparison });
  };
  // From anywhere on the page, for example from the list of scenarios
  document.addEventListener("keydown", (event) => {
    if (event.key !== "Enter" || !(event.ctrlKey || event.metaKey) || event.isComposing) return;
    if (root.hidden || document.querySelector("dialog[open]")) return;
    event.preventDefault();
    submit();
  });

  const readSetup = () => ({
    scanInbound: inbound.box.checked,
    scanOutbound: outbound.box.checked,
    onPersonalData: personalData.value,
    writtenReply: usesWrittenReply(),
    ...picker.choice,
  });

  const load = (next, nextInput) => {
    scenario = next;
    input = nextInput;
    prompt.value = input.prompt;
    reply.set("model");
    // Open what the scenario is about. Everything else stays one click away.
    context.show(input.documents.length ? "documents" : input.tools ? "tools" : null);
    edited();
    drawScans();
  };

  root.replaceChildren(
    el("div", { class: "composer__head" }, el("div", { class: "composer__name" }, title, about), reset),
    context.element,
    el("div", { class: "field composer__write" }, el("div", { class: "cluster cluster--between" }, el("label", { class: "field__label", for: promptId }, "Prompt"), count),
      el("div", { class: "composer__ask" }, prompt, el("div", { class: "composer__actions" }, send, compareButton)), problem),
    el("div", { class: "run-settings" },
      el("fieldset", { class: "run-group" }, el("legend", { class: "field__label" }, "Scans by AI Guardrails"), el("div", { class: "run-scans" }, inbound.element, outbound.element)),
      personalData.group,
      replyGroup,
      picker.element));
  replyGroup.hidden = true;
  load(null, draft);

  return {
    /** Fill in a scenario, or go back to the presenter's own prompt with null. */
    open(next) {
      if (!scenario) draft = input;
      load(next, next ? inputOf(next) : draft);
    },
    /** Both scans go on as soon as there is a key, and off again when it is gone. */
    setKey(next) {
      if (next === hasKey) return;
      hasKey = next;
      if (isKeyProblem) problem.hidden = true; // it was about the state before
      inbound.box.checked = outbound.box.checked = next;
      personalData.buttons.forEach((button) => { button.disabled = !next; });
      drawScans();
      drawHead();
      onSetup();
    },
    /** Show which button started the run that is going on, or null when it has ended. */
    setBusy(kind) {
      busy = Boolean(kind);
      setBusy(send, kind === "run");
      setBusy(compareButton, kind === "comparison");
    },
    get setup() { return readSetup(); },
    focus: () => prompt.focus({ preventScroll: true }),
  };
}
