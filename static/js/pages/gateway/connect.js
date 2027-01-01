// Step 1: sign in to the management server, then choose the gateway.

import { callout } from "../../components/status.js";
import { tabTarget } from "../../components/tabs.js";
import { toast } from "../../components/toast.js";
import { el, qs, qsa, setBusy } from "../../core/dom.js";
import { errorDetail, post } from "./api.js";
import { errorBlock, factList, showError } from "./blocks.js";
import { initGatewayChoice } from "./gateways.js";
import { currentStatus, hook, onStatus, refreshStatus, setStatus, show } from "./state.js";
import { isSystemData } from "./words.js";

const CA_MAX_BYTES = 64 * 1024;
const ADVANCED_FIELDS = ["ca_pem", "server_name", "local_ip"];
const input = (id) => document.getElementById(id);
const valueOf = (id) => input(id).value.trim();

// ------------------------------------------------------------------ the form

function serverTypeChoice(form) {
  const buttons = qsa("[data-server-type]", form);
  const select = (type, focus = false) => {
    buttons.forEach((button) => {
      const isChosen = button.dataset.serverType === type;
      button.setAttribute("aria-checked", String(isChosen));
      button.tabIndex = isChosen ? 0 : -1;
      if (isChosen && focus) button.focus();
    });
    show(hook("domain-group"), type === "MDS");
  };
  buttons.forEach((button, index) => {
    button.addEventListener("click", () => select(button.dataset.serverType));
    button.addEventListener("keydown", (event) => {
      const target = tabTarget(event.key, index, buttons.length);
      if (target === null) return;
      event.preventDefault();
      select(buttons[target].dataset.serverType, true);
    });
  });
  return { select, value: () => qs("[aria-checked=true]", form).dataset.serverType };
}

const signInMethod = () => qs("input[name=gw-auth]:checked").value;

function syncSignIn() {
  qsa("[data-auth]").forEach((group) => show(group, group.dataset.auth === signInMethod()));
}

/** Put the chosen file in the text field. */
async function readCertificate(fileInput, textArea) {
  const file = fileInput.files[0];
  if (!file) return;
  if (file.size > CA_MAX_BYTES) {
    toast("This file is larger than 64 KB, so it is not a certificate.", "error");
    fileInput.value = "";
    return;
  }
  try {
    textArea.value = await file.text();
  } catch {
    toast("This file could not be read.", "error");
  }
}

function loginBody(serverType) {
  const body = {
    server: valueOf("gw-server"), port: valueOf("gw-port") || "443", server_type: serverType,
    domain: serverType === "MDS" && !isSystemData(valueOf("gw-domain")) ? valueOf("gw-domain") : "",
    auth: signInMethod(), server_name: valueOf("gw-server-name"),
  };
  if (body.auth === "api-key") body.api_key = valueOf("gw-api-key");
  else Object.assign(body, { user: valueOf("gw-user"), password: input("gw-password").value });
  if (valueOf("gw-local-ip")) body.local_ip = valueOf("gw-local-ip");
  if (valueOf("gw-ca-pem")) body.ca_pem = valueOf("gw-ca-pem");
  else if (input("gw-ca-clear").checked) body.clear_ca = true;
  return body;
}

/** The form keeps no secret after it was used. */
function forgetSecrets() {
  ["gw-api-key", "gw-password", "gw-ca-pem", "gw-ca-file"].forEach((id) => { input(id).value = ""; });
  input("gw-ca-clear").checked = false;
}

function clearErrors(form) {
  hook("connect-error").replaceChildren();
  qsa("[aria-invalid]", form).forEach((field) => field.removeAttribute("aria-invalid"));
}

/** Show the error, and the field it is about. */
function showFormError(form, error) {
  const detail = errorDetail(error);
  showError(hook("connect-error"), error);
  const isAboutTrust = String(detail.code || "").startsWith("tls.");
  if (isAboutTrust || ADVANCED_FIELDS.includes(detail.field)) hook("advanced").open = true;
  const field = detail.field && qs(`[data-field="${CSS.escape(detail.field)}"]`, form);
  if (!field) return;
  field.setAttribute("aria-invalid", "true");
  if (!field.closest("[hidden]")) field.focus();
}

// ------------------------------------------------------------------ the connection

const SERVER_TYPES = { SMS: "Security Management", MDS: "Multi-Domain" };

function connectionFacts(connection) {
  return factList([
    ["Server", `${connection.server}${connection.port && connection.port !== 443 ? `:${connection.port}` : ""}`],
    ["Type", [SERVER_TYPES[connection.server_type], connection.release].filter(Boolean).join(", ")],
    ["Management API", connection.api_version],
    ["Domain", connection.domain || (connection.server_type === "MDS" && "None chosen yet")],
    ["Administrator", connection.user],
    ["Access", connection.read_only && "Read only. AI Guard cannot install a policy with this login."],
    ["Certificate SHA-1", connection.fingerprint_sha1],
  ]);
}

function fillDomains(domains) {
  if (!domains) return;
  input("gw-domain-list").replaceChildren(...domains.map((name) => el("option", { value: name })));
}

/** The form with what is known about the current connection, for a new login. */
function prefill(serverType, connection) {
  if (connection.server) input("gw-server").value = connection.server;
  if (connection.port) input("gw-port").value = connection.port;
  if (connection.server_type) serverType.select(connection.server_type);
  input("gw-domain").value = connection.domain || "";
  if (connection.auth !== "password") return;
  qs("input[name=gw-auth][value=password]").checked = true;
  input("gw-user").value = connection.user || "";
  syncSignIn();
}

/** What the server told besides the connection itself: warnings, and gateways it could not read. */
function showNotes(data) {
  hook("connected-notes").replaceChildren(
    ...(data.warnings || []).map((warning) => callout("warn", null, el("p", {}, warning))),
    ...(data.ca_source === "installer" ? [el("p", { class: "small muted" }, "The certificate was checked with the CA that the installer saved on this server.")] : []),
    ...(data.discover_error ? [errorBlock(data.discover_error, { tone: "warn" })] : []));
}

export function startConnect() {
  const form = input("gw-connect-form");
  const connectButton = input("gw-connect-btn");
  const disconnectButton = input("gw-disconnect-btn");
  const domainForm = hook("domain-switch");
  const serverType = serverTypeChoice(form);
  const gateways = initGatewayChoice();
  let wantsNewLogin = false;

  const render = (status) => {
    const connection = status.connection || {};
    const isConnected = Boolean(status.connected);
    show(hook("connected"), isConnected);
    show(hook("connect-card"), !isConnected || wantsNewLogin);
    show(hook("keep-connection"), isConnected);
    show(hook("ca-clear-row"), Boolean(status.web.mgmt_ca));
    hook("needs-ip").textContent = connection.local_ip ? ` (${connection.local_ip})` : "";
    if (isConnected) {
      hook("connection-facts").replaceChildren(connectionFacts(connection) || "");
      show(domainForm, connection.server_type === "MDS");
      input("gw-domain-pick").value = connection.domain || "";
    }
    gateways.render(status);
  };

  const askForLogin = (wanted) => {
    wantsNewLogin = wanted;
    if (wanted) prefill(serverType, currentStatus().connection || {});
    clearErrors(form);
    render(currentStatus());
  };

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!setBusy(connectButton, true)) return;
    clearErrors(form);
    try {
      const data = await post("connect", loginBody(serverType.value()));
      forgetSecrets();
      wantsNewLogin = false;
      fillDomains((data.connect || {}).domains);
      setStatus({ ...data, warnings: [] }); // here these are about the login: showNotes has them
      showNotes(data);
      input("gw-connected-title").focus();
    } catch (error) {
      await refreshStatus().catch(() => {}); // a failed login can end the earlier connection
      showFormError(form, error);
    } finally {
      setBusy(connectButton, false);
    }
  });

  domainForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = qs("button", domainForm);
    if (!setBusy(button, true)) return;
    try {
      const data = await post("domain", { domain: valueOf("gw-domain-pick") });
      fillDomains((data.connect || {}).domains);
      setStatus(data.status);
      showNotes(data);
    } catch (error) {
      showError(hook("connected-notes"), error);
    } finally {
      setBusy(button, false);
    }
  });

  disconnectButton.addEventListener("click", async () => {
    if (!setBusy(disconnectButton, true)) return;
    try {
      const data = await post("disconnect");
      hook("connected-notes").replaceChildren();
      setStatus(data.status);
      toast("Disconnected. AI Guard has forgotten the keys.", "success");
      input("gw-server").focus();
    } catch (error) {
      showError(hook("connected-notes"), error);
    } finally {
      setBusy(disconnectButton, false);
    }
  });

  hook("change-connection").addEventListener("click", () => {
    askForLogin(true);
    input("gw-server").focus();
  });
  hook("keep-connection").addEventListener("click", () => askForLogin(false));
  qsa("input[name=gw-auth]", form).forEach((radio) => radio.addEventListener("change", syncSignIn));
  input("gw-ca-file").addEventListener("change", () => readCertificate(input("gw-ca-file"), input("gw-ca-pem")));

  serverType.select(form.dataset.defaultServerType === "MDS" ? "MDS" : "SMS");
  syncSignIn();
  onStatus(render);
  connectButton.disabled = false;
}
