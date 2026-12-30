/*! SPDX-License-Identifier: GPL-3.0-only */
import mount from "../forms/render.cjs";
import { present } from "./present.mjs";
import { encrypt } from "./crypto.mjs";

const form = document.getElementById("response");
const title = document.getElementById("title");
const description = document.getElementById("description");
const status = document.getElementById("status");
const endpoint = window.location.pathname;
const outcomes = {
  invalid: "This link is invalid.",
  complete: "Interaction complete. You can close this tab.",
  rejected: "The interaction was rejected.",
  cancelled: "The interaction was cancelled.",
  expired: "This link has expired.",
  unavailable: "The instance is no longer connected.",
  pending: "Waiting for the instance to process the response…",
  duplicate: "That response is already being processed.",
  failed: "The interaction failed.",
  connection_failed: "The SSH connection to the server failed.",
  connection_timeout: "The SSH connection to the server timed out.",
  authentication_failed: "SSH authentication failed."
};
let current;
let busy = false;
let timer;
let generation = 0;
let returning = false;
const home = document.getElementById("relay-home");
const mobile = home && (window.navigator?.userAgentData?.mobile ||
  window.matchMedia?.("(display-mode: standalone), (pointer: coarse) and (hover: none)").matches);
const finished = ["complete", "cancelled", "rejected", "expired"];

function update(result) {
  if (returning) return;
  if (result.status !== "open") {
    status.textContent = outcomes[result.status] || "The interaction could not be completed.";
    if (result.status === "complete") status.dataset.success = "true";
    if (mobile && finished.includes(result.status)) {
      returning = true;
      clearTimeout(timer);
      const success = result.status === "complete";
      status.textContent = (success ? "Interaction complete." : outcomes[result.status]) +
        " Returning to Secure Relay…";
      title.textContent = "Secure Relay";
      description.textContent = "";
      setTimeout(() => window.location.replace(home.href), success ? 1500 : 2500);
    } else if (finished.includes(result.status) && result.status !== "complete") {
      status.textContent += " You can close this tab.";
    } else if (["failed","authentication_failed","connection_failed","connection_timeout","unavailable"].includes(result.status)) {
      status.textContent += " Request a new interaction in your conversation to try again.";
    }
    form.replaceChildren();
    form.hidden = true;
    current = null;
    return;
  }
  if (current?.form.challenge === result.form.challenge) return;
  const retry = title.textContent !== "Secure interaction";
  current = result;
  title.textContent = result.form.title;
  present(description, result.form, result.reminderScope);
  if (location.hash === "#paired") {
    const hint=document.createElement("p");
    hint.textContent="Respond here or on your paired phone. Only the first valid response is used.";
    description.append(hint);
  }
  if (Number.isFinite(result.expires)) showDeadline(result);
  status.textContent = retry ? "The instance requested another response." : "";
  form.replaceChildren();
  for (const link of result.form.links || []) {
    const url = new URL(link.url);
    if (url.protocol !== "https:" || url.username || url.password) continue;
    const row = document.createElement("p");
    const anchor = document.createElement("a");
    anchor.href = url.href;
    anchor.target = "_blank";
    anchor.rel = "noopener noreferrer";
    anchor.textContent = link.label + " ↗";
    const origin = document.createElement("strong");
    origin.textContent = url.origin;
    row.append(origin, document.createTextNode(" · "), anchor);
    form.append(row);
  }
  if (result.form.wizard) {
    const root=document.createElement("div");
    form.append(root);
    mount(root,result.form.wizard,result=>{
      if(result===null) submit("cancel");
      else if(typeof result==="string") submit(result,true);
      else submit(result.action,true,result.values);
    });
    if(result.form.wizard.preset){
      const cancel=document.createElement("button");
      cancel.type="button";
      cancel.className="relay-action";
      cancel.textContent="Cancel request";
      cancel.addEventListener("click",()=>submit("cancel"));
      form.append(cancel);
    }
    form.hidden=false;
    return;
  }
  for (const field of result.form.fields) {
    const label = document.createElement("label");
    label.className = "relay-field detail-label";
    label.textContent = field.label;
    const input = document.createElement("input");
    input.dataset.field = field.id;
    input.required = true;
    input.type = field.type === "secret" ? "password" : "text";
    input.autocomplete = "off";
    input.setAttribute("autocapitalize", "off");
    input.setAttribute("autocorrect", "off");
    input.setAttribute("spellcheck", "false");
    input.maxLength = 512;
    label.append(input);
    form.append(label);
  }
  const actions = document.createElement("div");
  actions.className = "relay-actions";
  const available = result.form.actions.length ? result.form.actions : [
    { id: "submit", label: "Submit", type: "primary" }, { id: "cancel", label: "Cancel", type: "danger" }
  ];
  for (const action of available) {
    const button = document.createElement("button");
    button.className = "relay-action";
    button.dataset.type = action.type;
    button.textContent = action.label;
    button.type = "button";
    button.addEventListener("click", () => {
      const explicit = result.form.actions.length > 0;
      const cancelled = !explicit && action.id === "cancel";
      if (cancelled || explicit || form.reportValidity()) submit(action.id, explicit);
    });
    actions.append(button);
  }
  form.append(actions);
  form.hidden = false;
}

function showDeadline(result) {
  const countdown=document.createElement("small");
  description.append(countdown);
  const tick=()=>{
    if(current!==result || !countdown.isConnected) return;
    const seconds=Math.max(0,Math.ceil((result.expires-Date.now())/1000));
    countdown.textContent="Expires in "+Math.floor(seconds/60)+"m "+seconds%60+"s";
    if(seconds) setTimeout(tick,1000);
  };
  tick();
}

function schedule(result, delay) {
  update(result);
  if (!returning && ["open", "pending", "duplicate"].includes(result.status))
    timer = setTimeout(poll, delay);
}

async function poll() {
  if (busy || returning) return;
  const attempt = ++generation;
  clearTimeout(timer);
  try {
    const response = await fetch(endpoint + "/form", { cache: "no-store", credentials: "same-origin" });
    if (!response.ok) throw new Error();
    const result = await response.json();
    if (attempt !== generation) return;
    schedule(result, 2500);
    return result.status;
  } catch {
    if (attempt !== generation) return;
    form.replaceChildren();
    form.hidden = true;
    current = null;
    status.textContent = "Could not check the request. Refresh to try again.";
  }
}

async function submit(action = "submit", explicit = false, answers) {
  const cancelled = !explicit && action === "cancel";
  if (busy || !current) return;
  busy = true;
  ++generation;
  clearTimeout(timer);
  const buttons = form.querySelectorAll("button");
  buttons.forEach((button) => { button.disabled = true; });
  const values = Object.create(null);
  if (cancelled) values.cancel = true;
  if (explicit) values.action = action;
  if (answers) values.values=answers;
  if(current.form.wizard) form.replaceChildren();
  for (const input of form.querySelectorAll("[data-field]")) {
    if (!cancelled) values[input.dataset.field] = input.value;
    input.value = "";
  }
  try {
    const payload = await encrypt(current.id, current.form, values);
    const response = await fetch(endpoint + "/response", {
      method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });
    if (response.status !== 202 && response.status !== 409) throw new Error();
    schedule(await response.json(), 500);
  } catch {
    // A lost HTTP response can follow successful delivery. Check before allowing a retry.
    status.textContent = "Could not confirm delivery. Checking the request…";
    busy = false;
    const previous = current;
    if(previous.form.wizard) current=null;
    const state = await poll();
    if (previous === current && state === "open") {
      status.textContent = "Response not received. " + (current.form.fields.length ?
        "Re-enter your input and try again." : "Please try again.");
      buttons.forEach((button) => { button.disabled = false; });
    }
  } finally {
    for (const field of Object.keys(values)) delete values[field];
    busy = false;
  }
}
form.addEventListener("submit", (event) => {
  event.preventDefault();
  if (current && !current.form.wizard && !current.form.actions.length && form.reportValidity()) submit();
});

if (window.isSecureContext && globalThis.crypto?.subtle) poll();
else status.textContent = "This interaction requires a trusted HTTPS connection.";
