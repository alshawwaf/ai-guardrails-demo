// The LLM Guard models: what each one is for, whether it is on this server, and on or off.

import { openDialog } from "../../components/dialog.js";
import { icon } from "../../components/icons.js";
import { errorState, loadingState } from "../../components/state.js";
import { pill } from "../../components/status.js";
import { toast } from "../../components/toast.js";
import { api, isSignedOut, messageOf } from "../../core/api.js";
import { el, setBusy } from "../../core/dom.js";
import { poll } from "../../core/poll.js";

const ASK_EVERY = 1000;

/** What to say about a model: {label, tone, icon, note} */
export function modelState(model) {
  const { state, error } = model.download;
  if (state === "downloading") return { label: "Downloading", tone: "info", icon: "download", note: null };
  if (state === "failed") return { label: "Download failed", tone: "warn", icon: "error", failed: true, note: error };
  if (state === "downloaded") {
    return { label: "Downloaded", tone: "ok", icon: "check", note: model.active && !model.loaded ? "The next scan loads it into memory first. That can take a minute." : null };
  }
  return { label: "Not downloaded", icon: "off", note: model.active ? "It is on, but it cannot scan without its model." : null };
}

/** @param {{onClose: () => void}} options */
export function openModels({ onClose }) {
  const list = el("div", { class: "models" }, loadingState("Loading the models"));
  const cards = new Map();
  let stop = null; // set while a model is being downloaded
  let isClosed = false;
  let isLost = false; // the last question failed, and the page has said so

  const refresh = async () => {
    try {
      const models = await api.get("/api/models/status");
      if (isClosed) return;
      isLost = false;
      for (const model of models) {
        if (!cards.has(model.id)) cards.set(model.id, createCard(model, refresh));
        cards.get(model.id).update(model);
      }
      if (list.childElementCount !== cards.size || list.firstElementChild.matches(".state")) list.replaceChildren(...[...cards.values()].map((card) => card.element));
      const isLoading = models.some((model) => model.download.state === "downloading");
      if (isLoading) stop ??= poll(refresh, ASK_EVERY);
      else leave();
    } catch (error) {
      if (isSignedOut(error) || isClosed) return;
      // A download goes on without this page, so the page goes on asking.
      if (stop && !isLost) toast(`${messageOf(error)} The page keeps asking.`, "warning");
      else if (!stop && cards.size) toast(messageOf(error), "error");
      isLost = true;
      if (!cards.size) list.replaceChildren(errorState("Could not load the models", messageOf(error), refresh));
    }
  };

  const leave = () => {
    stop?.();
    stop = null;
  };

  openDialog({
    title: "LLM Guard models",
    size: "lg",
    body: el("div", { class: "stack" },
      el("p", { class: "muted" }, "Every scanner has a model of its own, which runs on this server. A download comes from huggingface.co, so the server needs the internet once. Texts you scan stay on the server."),
      list),
    onClose: () => {
      isClosed = true;
      leave();
      onClose();
    },
  });
  refresh();
}

function createCard(model, refresh) {
  const state = el("span");
  const note = el("p", { class: "models__note small" });
  const bar = el("progress", { class: "progress", max: 100, "aria-label": `Download of ${model.scanner}` });
  const percent = el("span", { class: "num" });
  const progress = el("div", { class: "progress-row", hidden: true }, bar, percent);
  let current = model;

  const box = el("input", { type: "checkbox", role: "switch", onchange: async () => {
    const wanted = box.checked;
    try {
      await api.post("/api/models/toggle", { id: model.id, enabled: wanted });
    } catch (error) {
      box.checked = !wanted;
      if (!isSignedOut(error)) toast(messageOf(error), "error");
    }
    refresh();
  } });
  const download = el("button", { class: "btn btn--sm", type: "button", onclick: async () => {
    if (!setBusy(download, true)) return;
    try {
      await api.post("/api/models/download", { id: model.id });
    } catch (error) {
      if (!isSignedOut(error)) toast(messageOf(error), "error");
    }
    setBusy(download, false);
    await refresh();
  } });

  const element = el("section", { class: "models__item", "aria-label": model.scanner, dataset: { model: model.parent_key } },
    el("div", { class: "models__text" },
      el("div", { class: "cluster" }, el("h3", {}, model.scanner), state),
      el("p", {}, model.description),
      el("p", { class: "muted small models__repo" }, el("span", { class: "mono" }, model.repository), `, ${model.size}`),
      progress, note),
    el("div", { class: "models__actions" },
      el("label", { class: "switch" }, box, el("span", { class: "switch__track" }), el("span", {}, "Use", el("span", { class: "sr-only" }, ` ${model.scanner}`))),
      download));

  return {
    element,
    update(next) {
      const before = current.download.state;
      current = next;
      const look = modelState(next);
      element.dataset.state = next.download.state;
      state.replaceChildren(pill(look.label, look));
      note.textContent = look.note || "";
      note.hidden = !look.note;
      box.checked = next.active;
      const loading = next.download.state === "downloading";
      progress.hidden = !loading;
      bar.value = next.download.progress;
      percent.textContent = `${next.download.progress}%`;
      const hadFocus = document.activeElement === download;
      download.hidden = loading || next.downloaded;
      if (hadFocus && download.hidden) box.focus();
      if (!download.hidden && !download.getAttribute("aria-busy")) download.replaceChildren(icon("download"), `${next.download.state === "failed" ? "Try again" : "Download"} (${next.size})`);
      if (before === "downloading" && next.downloaded) toast(`${next.scanner}: the model is downloaded.${next.active ? "" : " Switch it on to use it."}`, "success");
    },
  };
}

