// Step 5: the presenter's page. One scene, one large result, and the prompts sent so far.
// Opening the page sends nothing: a provider is only contacted when the user starts something.

import { callout, pill } from "../../components/status.js";
import { emptyState } from "../../components/state.js";
import { confirmDialog } from "../../components/dialog.js";
import { toast } from "../../components/toast.js";
import { announce, el, prefersReducedMotion, qsa, setBusy } from "../../core/dom.js";
import { plural, shorten } from "../../core/format.js";
import { GatewayError, get, post } from "./api.js";
import { actionButton } from "./actions.js";
import { errorBlock, showError } from "./blocks.js";
import { jobInTheWay } from "./jobs.js";
import { createProgress } from "./progress.js";
import { providerLabel } from "../../domain/providers.js";
import { historyTable, livePath, resultPicks, resultView } from "./results.js";
import { currentStatus, hook, pageUrl, refreshStatus, setStatus, show } from "./state.js";
import { NO_GATEWAY, countResults, findCheck, headlineResult, pathText } from "./words.js";

const input = (id) => document.getElementById(id);
const link = (step, text) => el("a", { href: pageUrl(step) }, text);

// ------------------------------------------------------------------ what the presenter must know first

function policyNote(status) {
  if (!status.connected) {
    return callout("info", "Not connected to a management server",
      el("p", {}, "Prompts go out, but AI Guard cannot look for the gateway logs, and does not know which policy is installed. ", link("connect", "Go to Connect")));
  }
  const policy = status.demo_policy || { state: "unknown", text: "" };
  if (policy.state === "installed") return null;
  if (policy.state === "not_installed") {
    return callout("warn", "The demo policy is not installed", el("p", {}, `${policy.text} The prompts will probably go through. `, link("install", "Go to Approve and install")));
  }
  return callout("warn", "It is not known if the demo policy is installed", el("p", {}, `${policy.text} `, link(status.gateway ? "install" : "connect", status.gateway ? "Go to Approve and install" : "Choose a gateway")));
}

function installNote(status) {
  const check = findCheck(status.preflight, "last_install");
  if (!check || status.web.preflight_outdated || !["fail", "warn"].includes(check.status)) return null;
  return callout(check.status === "fail" ? "bad" : "warn", check.title, el("p", {}, check.detail, " ", link("preflight", "See Preflight")));
}

// ------------------------------------------------------------------ the page

export function startDemo() {
  const gateway = (currentStatus().gateway || {}).name || NO_GATEWAY;
  const results = new Map();
  let providers = [];
  let scenes = [];
  let scene = null;
  let shown = null;
  let run = { scene: null, results: [], closingLine: "", steps: null }; // the prompts that were sent together
  let promptId = "custom";

  const provider = () => input("gw-provider").value;
  const textArea = input("gw-prompt-text");
  const lookAgain = el("button", { class: "btn btn--sm", type: "button" }, "Look for the log again");

  const drawNotices = (status) => hook("demo-notice").replaceChildren(...[policyNote(status), installNote(status)].filter(Boolean));

  const drawHistory = () => {
    const list = [...results.values()];
    const { expected, unproven, unexpected } = countResults(list);
    hook("demo-counters").replaceChildren(...(list.length ? [
      expected && pill(`${expected} as expected`, { tone: "ok", icon: "check" }),
      unproven && pill(`${unproven} not proven`, { tone: "warn", icon: "help" }),
      unexpected && pill(`${unexpected} not as expected`, { tone: "warn", icon: "alert" }),
    ].filter(Boolean) : []));
    show(input("gw-new-demo"), list.length > 0);
    hook("history").replaceChildren(list.length
      ? historyTable(list, gateway, openResult)
      : emptyState("No prompts yet", "Run a scene, or send your own prompt."));
  };

  function showResult(result, { focus = false } = {}) {
    shown = result;
    const card = hook("result-card");
    show(card, Boolean(result));
    hook("result-body").replaceChildren();
    show(hook("result-picks"), run.results.length > 1);
    if (!result) return;
    hook("result-title").textContent = run.scene ? `Result of scene ${run.scene.number}` : "Result";
    hook("result-picks").replaceChildren(...resultPicks(run.results, result, gateway, (picked) => {
      showResult(picked);
      hook("result-picks").querySelector("[aria-pressed=true]").focus();
    }));
    hook("result-body").replaceChildren(...resultView(result, { gateway, isConnected: Boolean(currentStatus().connected), lookAgain, closingLine: run.closingLine }),
      run.steps ? el("details", { class: "gw-more" }, el("summary", {}, "Show the steps of this run"), run.steps) : "");
    if (focus) showCard(card);
  }

  function showCard(card) {
    card.focus({ preventScroll: true });
    card.scrollIntoView({ behavior: prefersReducedMotion() ? "auto" : "smooth", block: "start" });
  }

  /** One prompt by itself: from the table, or sent by hand. */
  function openResult(result) {
    run = { scene: null, results: [result], closingLine: "", steps: null };
    hook("scene-progress").replaceChildren();
    showResult(result, { focus: true });
  }

  const keep = (list) => {
    list.forEach((result) => results.set(result.id, result));
    run.results = run.results.map((result) => results.get(result.id) || result);
    drawHistory();
    refreshStatus().catch(() => {}); // the line of steps counts the prompts
  };

  // ---- scenes

  const drawChips = () => {
    hook("prompt-chips").replaceChildren(...(scene.prompts.length ? [el("p", { class: "small muted" }, "Take a prompt of this scene, or type your own.")] : []),
      ...scene.prompts.map((prompt) => el("button", { class: "gw-chip", type: "button", onclick: () => {
        textArea.value = prompt.text;
        input("gw-expect").value = prompt.expect;
        promptId = prompt.id;
        textArea.focus();
      } }, shorten(prompt.text, 110))));
  };

  const selectScene = (next) => {
    scene = next;
    qsa("[data-scene]").forEach((button) => button.setAttribute("aria-current", String(button.dataset.scene === scene.id)));
    show(hook("scene-panel"));
    hook("scene-title").textContent = scene.title;
    hook("scene-say").textContent = scene.say;
    hook("scene-error").replaceChildren();
    const needsModeration = scene.requires === "moderation" && !currentStatus().web.moderation_on;
    hook("scene-notes").replaceChildren(...[
      scene.note && el("p", { class: "help" }, scene.note),
      needsModeration && callout("warn", "Content moderation is not known to be on", el("p", {}, "These prompts will probably go through. Turn it on with a new plan. ", link("configure", "Go to Configure"))),
    ].filter(Boolean));
    const isOwn = scene.prompts.length === 0;
    show(input("gw-scene-run"), !isOwn);
    hook("composer-box").classList.toggle("is-only", isOwn);
    hook("composer-box").open = isOwn;
    input("gw-send").classList.toggle("btn--primary", isOwn); // one main button
    drawChips();
    window.history.replaceState(null, "", `#${scene.id}`);
  };

  const drawScenes = () => hook("scene-list").replaceChildren(...scenes.map((item) => el("li", {},
    el("button", { class: "gw-scene", type: "button", dataset: { scene: item.id }, onclick: () => selectScene(item) },
      el("span", { class: "gw-scene__no" }, item.number),
      el("span", {}, item.title, el("small", {}, item.prompts.length ? plural(item.prompts.length, "prompt") : "Type a prompt"))))));

  /** Follow a scene that the server runs. `target` names it: after a reload it need not be the one on the page. */
  const followScene = async ({ id: jobId, target }) => {
    input("gw-provider").value = target.provider;
    drawKeyHint();
    if (scene.id !== target.scene_id) selectScene(scenes.find((item) => item.id === target.scene_id));
    const button = input("gw-scene-run");
    const progress = createProgress("Scene");
    const card = hook("result-card");
    const running = scene;
    setBusy(button, true);
    run = { scene: running, results: [], closingLine: "", steps: null };
    showResult(null);
    hook("scene-error").replaceChildren();
    hook("result-title").textContent = `Scene ${running.number} is running`;
    hook("scene-progress").replaceChildren(livePath({ provider: providerLabel(provider()), gateway }), progress.element);
    show(card);
    showCard(card);
    try {
      const job = await progress.follow(jobId);
      if (job.status !== "done") throw new GatewayError(job.error || { what: "The scene did not finish" }, 500);
      const list = job.result.results || [];
      hook("scene-progress").replaceChildren();
      run = { scene: running, results: list, closingLine: job.result.closing_line, steps: progress.element };
      keep(list);
      showResult(headlineResult(list));
    } catch (error) {
      hook("result-title").textContent = `Scene ${running.number} stopped`;
      hook("scene-progress").replaceChildren(errorBlock(error), progress.element);
    } finally {
      setBusy(button, false);
    }
  };

  const runScene = async () => {
    if (!setBusy(input("gw-scene-run"), true)) return;
    try {
      const { job } = await post("scene", { scene_id: scene.id, provider: provider() });
      await followScene(job);
    } catch (error) {
      setBusy(input("gw-scene-run"), false);
      const running = jobInTheWay(error);
      if (running && running.kind === "scene") await followScene(running);
      else showError(hook("scene-error"), error);
    }
  };

  // ---- one prompt

  const sendPrompt = async (event) => {
    event.preventDefault();
    const button = input("gw-send");
    hook("send-error").replaceChildren();
    if (!textArea.value.trim()) {
      hook("send-error").replaceChildren(errorBlock({ what: "Type a prompt first", state: "Nothing was sent." }));
      textArea.focus();
      return;
    }
    if (!setBusy(button, true)) return;
    try {
      const data = await post("prompt", { text: textArea.value, provider: provider(), expect: input("gw-expect").value, prompt_id: promptId });
      keep([data.result]);
      openResult(data.result);
      (data.warnings || []).forEach((warning) => toast(warning, "warning"));
    } catch (error) {
      showError(hook("send-error"), error);
    } finally {
      setBusy(button, false);
    }
  };

  const drawKeyHint = () => {
    const chosen = providers.find((item) => item.name === provider());
    hook("key-hint").textContent = chosen && chosen.key !== "saved"
      ? `No ${chosen.label} key is saved in Settings, so AI Guard sends a placeholder. A gateway in the path can still read the prompt. A prompt that goes through gets the answer that the key is wrong.`
      : "";
  };

  // ---- checks the user asks for

  const checkTls = async () => {
    const button = input("gw-tls-check");
    if (!setBusy(button, true)) return;
    const box = hook("tls-result");
    try {
      const data = await post("tls-check", { provider: provider() });
      const output = el("div", {});
      const isInspected = data.tls.status === "inspected";
      box.replaceChildren(callout(isInspected ? "ok" : "warn", isInspected ? "The gateway can read this traffic" : "The gateway may not read this traffic",
        el("p", {}, data.text),
        data.tls.status === "untrusted" && el("div", {}, actionButton({ id: "outbound_ca", label: "Export outbound CA" }, output, checkTls)),
        data.tls.status === "not_inspected" && el("p", {}, link("preflight", "See what to do on Preflight")), output));
    } catch (error) {
      showError(box, error);
    } finally {
      setBusy(button, false);
    }
  };

  lookAgain.addEventListener("click", async () => {
    if (!setBusy(lookAgain, true)) return;
    try {
      const data = await post("correlate", run.scene ? { scene_id: run.scene.id, result_ids: run.results.map((result) => result.id) } : {});
      run.closingLine = data.closing_line;
      keep(data.results);
      showResult(results.get(shown.id) || shown);
      announce((results.get(shown.id) || shown).log_match ? "Gateway log found" : "No gateway log found yet");
      if (data.correlate_error) hook("result-body").append(errorBlock(data.correlate_error, { tone: "warn" }));
    } catch (error) {
      hook("result-body").append(errorBlock(error));
    } finally {
      setBusy(lookAgain, false);
    }
  });

  const newDemo = async () => {
    const isSure = await confirmDialog({
      title: "Start a new demo", confirmLabel: "Start a new demo", danger: false,
      message: "The results on this page are removed. The connection, the key and the installed policy stay. The prompts stay in the Logs of this app.",
    });
    if (!isSure) return;
    try {
      const data = await post("results/clear");
      setStatus(data.status);
      results.clear();
      keep(data.status.results);
      showResult(null);
      hook("tls-result").replaceChildren();
      hook("scene-progress").replaceChildren();
      drawNotices(data.status);
      if (scenes.length) selectScene(scenes[0]);
      input("gw-scene-title").scrollIntoView({ block: "center" });
    } catch (error) {
      toast(error.message, "error");
    }
  };

  input("gw-scene-run").addEventListener("click", runScene);
  hook("composer").addEventListener("submit", sendPrompt);
  input("gw-tls-check").addEventListener("click", checkTls);
  input("gw-new-demo").addEventListener("click", newDemo);
  input("gw-provider").addEventListener("change", () => { drawKeyHint(); hook("tls-result").replaceChildren(); });
  textArea.addEventListener("input", () => { promptId = "custom"; });

  const status = currentStatus();
  if (status.gateway) hook("demo-path").textContent = pathText(status.preflight, gateway);
  drawNotices(status);
  (status.results || []).forEach((result) => results.set(result.id, result));
  drawHistory();
  const { job } = status;
  const isRunning = Boolean(job) && job.kind === "scene" && job.status === "running";
  const last = [...results.values()].pop();
  if (!isRunning && last) {
    run.results = [last];
    showResult(last);
  }

  get("scenes").then((data) => {
    scenes = data.scenes;
    providers = data.providers;
    input("gw-provider").replaceChildren(...providers.map((item) => el("option", { value: item.name }, `${item.label}, ${item.model}`)));
    drawKeyHint();
    drawScenes();
    const wanted = isRunning ? job.target.scene_id : window.location.hash.slice(1);
    selectScene(scenes.find((item) => item.id === wanted) || scenes[0]);
    if (isRunning) followScene(job);
    input("gw-send").disabled = false;
    input("gw-tls-check").disabled = false;
  }).catch((error) => showError(hook("scene-list"), error));
}
