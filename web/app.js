import { createClient, safeErrorMessage, setFieldError, setText } from "./vendor/okcore/ok.js";
import { watchEvents } from "./vendor/okcore/live.js";
import { bytes, duration, formatInstant, hero, identityExpiryBadge, isIdentityRevoked, list, logLine, setupStep, toMs, toSeconds } from "./view.js";

const $ = (id) => document.getElementById(id);
const el = (tag, text = "", className = "") => {
  const node = document.createElement(tag);
  node.textContent = text;
  if (className) node.className = className;
  return node;
};
// Writing only what changed keeps screen readers quiet and selections alive.
const put = (id, text) => { if ($(id).textContent !== text) setText($(id), text); };

const client = createClient({
  timeoutMs: 30000,
  headers: { "X-OkProxy-Token": document.querySelector("meta[name=okproxy-token]").content },
});
const post = (path, body = {}) => client.post(path, body);

let state = null;
let inSetup = false;
let savingAutostart = false;

// ---- state ----

function render() {
  if (!state) return;
  const { app, settings, identity } = state;
  document.title = `${state.status.state === "connected" ? "●" : "○"} ${app.name}`;
  put("version", app.version);
  $("mode").hidden = !app.dev && !app.mock;
  put("mode", app.mock ? "Demo, not a real tunnel" : "Dev");
  put("log-file", app.logFile);

  // The guide stays until the first start, also when its last field is filled.
  inSetup = !state.running && state.status.state !== "failed" && (inSetup || !identity || !settings.target);
  // The identity card, which shows its own errors, is hidden during the setup.
  const warning = [state.warning, inSetup && state.identityError].filter(Boolean).join(" ");
  $("warning").hidden = !warning;
  put("warning", warning);
  $("setup").hidden = !inSetup;
  $("hero").hidden = inSetup;
  $("settings-card").hidden = inSetup;
  $("identity-card").hidden = inSetup;
  if (inSetup) renderSetup();
  renderHero();
  renderLanes();
  renderSettings();
  renderIdentity();
}

function renderHero() {
  const { status, identity, running } = state;
  const now = Date.now();
  const h = hero(state, now);
  $("hero").dataset.tone = h.tone;
  $("hero-badge").className = `badge ${h.tone}`;
  put("hero-badge", h.badge);
  put("hero-title", h.title);
  put("hero-detail", h.why);
  put("hero-next", h.next);
  put("hero-raw", h.raw);
  renderDomains(status.domains ?? []);
  put("route-target", status.target || "no local target yet");
  const importPrimary = !running && h.action === "import";
  $("import-replacement").hidden = !importPrimary;
  $("start").hidden = running;
  $("start").classList.toggle("primary", !importPrimary);
  $("stop").hidden = !running;
  put("start", status.state === "failed" ? "Try again" : "Start");
  put("traffic", running ? `${status.activeStreams} open ${status.activeStreams === 1 ? "request" : "requests"} · ${bytes(status.bytesIn)} in · ${bytes(status.bytesOut)} out${status.reconnects ? ` · reconnected ${status.reconnects}×` : ""}` : "");
  if (!savingAutostart) $("autostart").checked = state.autostart;
  $("autostart").disabled = !identity;
}

let shownDomains = "";
function renderDomains(domains) {
  const key = domains.join(" ");
  if (key === shownDomains && $("route-domains").childNodes.length) return;
  shownDomains = key;
  const parts = domains.slice(0, 3).flatMap((d, i) => {
    const a = el("a", d);
    a.href = `https://${d}/`;
    a.target = "_blank";
    a.rel = "noreferrer";
    return i ? [", ", a] : [a];
  });
  if (domains.length > 3) parts.push(` and ${domains.length - 3} more`);
  $("route-domains").replaceChildren(...(parts.length ? parts : ["no domain yet"]));
}

function renderLanes() {
  const lanes = state.status.lanes ?? [];
  $("lanes-card").hidden = !state.running || lanes.length === 0;
  const up = lanes.filter((l) => l.state === "connected").length;
  put("lanes-note", `${state.status.server}${lanes.length > 1 ? `, ${up} of ${lanes.length} up` : ""}`);
  const rows = $("lanes");
  while (rows.children.length > lanes.length) rows.lastChild.remove();
  lanes.forEach((lane, i) => {
    const row = rows.children[i] ?? rows.appendChild(document.createElement("tr"));
    while (row.children.length < 4) row.append(document.createElement("td"));
    const connected = lane.state === "connected";
    const cells = [lane.name, lane.state, duration(Date.now() - new Date(lane.since)), connected && lane.rttMs > 0 ? `${lane.rttMs.toFixed(0)} ms` : "–"];
    cells.forEach((text, n) => { if (row.children[n].textContent !== text) row.children[n].textContent = text; });
    row.children[1].className = connected ? "good" : "attention";
  });
}

function renderIdentity() {
  const id = state.identity;
  $("identity-facts").hidden = $("id-ca").hidden = !id;
  const notice = $("identity-notice");
  let problem = state.identityError ?? "";
  let tone = "error";
  if (id) {
    put("id-name", id.name);
    put("id-domains", id.domains.join(", "));
    put("id-server", id.server);
    put("id-serial", id.serial);
    put("id-ca-pq", id.caFingerprints.pq);
    put("id-ca-classic", id.caFingerprints.classic);
    const e = identityExpiryBadge(id.expires, state.status, Date.now());
    const when = formatInstant(id.expires);
    $("id-expires").replaceChildren(when, el("span", e.text, `badge ${e.tone}`));
    if (isIdentityRevoked(state.status)) {
      tone = "error";
      problem ||= "This identity was revoked by the server. Import a replacement file below.";
    } else if (e.tone === "attention") {
      tone = "attention";
      problem ||= "This identity expires soon. Ask for a new file and import it here. The tunnel stops working when it expires.";
    } else if (e.tone === "error") problem ||= "This identity has expired. Ask for a new file and import it here.";
  }
  notice.hidden = !problem;
  notice.className = `notice ${tone}`;
  put("identity-notice", problem);
  for (const drop of drops) setText(drop.label, id ? "Import another identity: choose the file, or drop it here" : "Choose the identity file, or drop it here");
}

// ---- first run ----

function renderSetup() {
  const step = setupStep(state);
  const order = ["identity", "target", "start"];
  order.forEach((name, i) => {
    const li = $(`step-${name}`);
    const at = order.indexOf(step);
    li.className = i < at ? "done" : i === at ? "current" : "waiting";
    if (i === at) li.setAttribute("aria-current", "step");
    else li.removeAttribute("aria-current");
  });
  const id = state.identity;
  put("setup-identity", id ? `${id.name}, for ${list(id.domains)}` : "");
  put("setup-server", id ? `The tunnel goes to ${state.status.server}.` : "");
  const target = $("setup-target");
  if (document.activeElement !== target && !target.value) target.value = state.settings.target;
}

$("setup-target-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const input = $("setup-target");
  const target = input.value.trim();
  if (!target) {
    setFieldError(input, $("setup-target-error"), "Type the address of your program, for example localhost:3000.");
    input.focus();
    return;
  }
  await act(event.submitter, () => post("/api/settings", { target }), (error) => setFieldError(input, $("setup-target-error"), error));
  if (inSetup && setupStep(state) === "start") $("setup-start").focus();
});
$("setup-start").addEventListener("click", (event) => act(event.currentTarget, () => post("/api/start"), (error) => put("setup-start-error", error)));

// ---- actions ----

/** Runs a change with its button locked, then shows the new state or the error. */
async function act(button, change, showError) {
  if (button?.disabled) return false;
  showError("");
  if (button) button.disabled = true;
  try {
    const answer = await change();
    if (answer?.status) { state = answer; render(); }
    return true;
  } catch (error) {
    showError(safeErrorMessage(error, "This did not work."), error.body?.field);
    return false;
  } finally {
    if (button) button.disabled = false;
  }
}

$("import-replacement").addEventListener("click", () => {
  const picker = drops[1].input;
  $("identity-card").scrollIntoView({ behavior: "smooth", block: "nearest" });
  picker.focus();
});
$("start").addEventListener("click", async (event) => {
  await act(event.currentTarget, () => post("/api/start"), (error) => put("hero-error", error));
  if ($("start").hidden) $("stop").focus();
});
$("stop").addEventListener("click", async (event) => {
  await act(event.currentTarget, () => post("/api/stop"), (error) => put("hero-error", error));
  if ($("stop").hidden) $("start").focus();
});
$("autostart").addEventListener("change", async (event) => {
  const on = event.currentTarget.checked;
  savingAutostart = true;
  await act(null, () => post("/api/settings", { autostart: on }), (error) => put("autostart-error", error));
  savingAutostart = false;
  render();
});

// ---- connection settings ----

const form = $("settings");
const field = (name) => form.elements[name];
const TIMES = ["targetTimeoutMs", "targetKeepaliveMs"];
let dirty = false;

function renderSettings() {
  const { settings: s, identity } = state;
  field("server").placeholder = identity?.server ?? "";
  put("server-hint", !identity ? "Leave this empty to use the address in your identity file."
    : s.server && s.server !== identity.server ? `Your identity file says ${identity.server}. Empty this field to use that.`
      : `Leave this empty to use ${identity.server} from your identity file.`);
  $("save").disabled = $("discard").disabled = !dirty;
  if (dirty) {
    put("settings-note", state.running ? "Saving restarts the tunnel. Open requests are cut off." : "");
    return;
  }
  field("target").value = s.target;
  field("server").value = s.server;
  field("domains").value = s.domains.join("\n");
  field("parallelSockets").value = s.parallelSockets;
  field("preserveHost").checked = s.preserveHost;
  field("multipath").checked = s.multipath;
  for (const name of TIMES) field(name).value = toSeconds(s[name]);
}

function clearSettingErrors() {
  for (const p of form.querySelectorAll(".error-text")) {
    const input = field(p.id.replace("error-", ""));
    setFieldError(input ?? null, p, "");
  }
}

function settingError(name, message) {
  const input = name ? field(name) : null;
  if (!input) { put("error-settings", message); return; }
  if ($("advanced").contains(input)) $("advanced").open = true;
  setFieldError(input, $(`error-${name}`), message);
  input.focus();
}

form.addEventListener("input", () => {
  dirty = true;
  renderSettings();
});
$("discard").addEventListener("click", () => {
  dirty = false;
  clearSettingErrors();
  put("settings-note", "");
  renderSettings();
  field("target").focus();
});
form.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!dirty) return;
  clearSettingErrors();
  const change = {
    target: field("target").value, server: field("server").value,
    domains: field("domains").value.split(/[\s,]+/).filter(Boolean),
    preserveHost: field("preserveHost").checked, multipath: field("multipath").checked,
    parallelSockets: Number(field("parallelSockets").value),
  };
  if (!Number.isInteger(change.parallelSockets)) return settingError("parallelSockets", "Parallel connections: choose 1 to 32");
  for (const name of TIMES) {
    change[name] = toMs(field(name).value);
    if (change[name] === null) return settingError(name, "Type a number of seconds, or 0 for no limit.");
  }
  const wasRunning = state.running;
  dirty = false; // so that the answer fills the form; an error brings it back
  const ok = await act($("save"), () => post("/api/settings", change), (error, name) => { if (error) { dirty = true; settingError(name, error); } });
  renderSettings();
  if (ok) put("settings-note", wasRunning ? "Saved. The tunnel restarted with the new settings." : "Saved.");
});

// ---- identity import ----

const drops = ["setup-drop", "card-drop"].map((place) => {
  const root = $("drop-template").content.firstElementChild.cloneNode(true);
  $(place).append(root);
  const drop = { root, input: root.querySelector("input"), label: root.querySelector(".drop-label"), error: root.querySelector(".error-text") };
  drop.error.id = `${place}-error`;
  drop.input.addEventListener("change", () => { if (drop.input.files[0]) importFile(drop, drop.input.files[0]); });
  return drop;
});

const hasFiles = (event) => event.dataTransfer?.types.includes("Files");
// A file dropped beside the box must not replace the page.
for (const type of ["dragover", "drop"]) window.addEventListener(type, (event) => { if (hasFiles(event)) event.preventDefault(); });
for (const drop of drops) {
  let depth = 0; // dragenter and dragleave also fire for the children
  const over = (on) => drop.root.classList.toggle("over", on);
  drop.root.addEventListener("dragenter", () => { depth += 1; over(true); });
  drop.root.addEventListener("dragleave", () => { depth -= 1; over(depth > 0); });
  drop.root.addEventListener("drop", (event) => {
    depth = 0;
    over(false);
    const file = event.dataTransfer.files[0];
    if (file) importFile(drop, file);
  });
}

async function importFile(drop, file) {
  const showError = (error) => setFieldError(drop.input, drop.error, error);
  showError("");
  try {
    if (file.size > 128 * 1024) return showError("This file is too large for an identity file.");
    if (state?.identity && !(await confirmReplace(state.identity))) return;
    drop.input.disabled = true;
    // The file is JSON itself and goes out unchanged; the app checks it.
    await client.post("/api/identity", await file.text(), { headers: { "Content-Type": "application/json" } });
    state = await client.get("/api/state");
    render();
    if (inSetup) (setupStep(state) === "target" ? $("setup-target") : $("setup-start")).focus();
  } catch (error) {
    showError(safeErrorMessage(error, "The file could not be read."));
  } finally {
    drop.input.disabled = false;
    drop.input.value = ""; // the same file can be chosen again
  }
}

function confirmReplace(old) {
  const dialog = $("replace");
  put("replace-text", `“${old.name}” for ${list(old.domains)} is replaced and not kept.${state.running ? " The tunnel restarts." : ""}`);
  dialog.returnValue = "cancel";
  dialog.showModal();
  return new Promise((resolve) => dialog.addEventListener("close", () => resolve(dialog.returnValue === "replace"), { once: true }));
}

// ---- log ----

const LOG_MAX = 2000;
const log = $("log");
const follow = $("follow");
let rawLines = [];

function addLines({ first, lines }) {
  if (first) { rawLines = []; log.replaceChildren(); }
  if (!lines.length) return;
  rawLines.push(...lines.map((l) => l.text));
  const rows = lines.map(({ text }) => {
    const parsed = logLine(text);
    const row = el("div", "", parsed.level);
    if (parsed.time) row.append(el("time", parsed.time), " ");
    if (parsed.level && parsed.level !== "INFO") row.append(`${parsed.level} `);
    row.append(parsed.text);
    return row;
  });
  log.append(...rows);
  const extra = rawLines.length - LOG_MAX;
  if (extra > 0) {
    const before = log.scrollHeight;
    rawLines.splice(0, extra);
    for (let i = 0; i < extra; i += 1) log.firstChild.remove();
    if (!follow.checked) log.scrollTop -= before - log.scrollHeight;
  }
  if (follow.checked) toEnd();
}

function toEnd() { log.scrollTop = log.scrollHeight; }
// Scrolling up to read pauses; coming back to the end follows again.
log.addEventListener("scroll", () => {
  follow.checked = log.scrollHeight - log.scrollTop - log.clientHeight < 16;
});
follow.addEventListener("change", () => { if (follow.checked) toEnd(); });

$("copy").addEventListener("click", async () => {
  const button = $("copy");
  try {
    await navigator.clipboard.writeText(`${rawLines.join("\n")}\n`);
    setText(button, "Copied");
  } catch {
    getSelection().selectAllChildren(log); // the user can copy it by hand
    setText(button, "Selected");
  }
  setTimeout(() => setText(button, "Copy"), 1500);
});

// ---- live updates ----

let lost = null;
watchEvents("/api/events", ({ type, data }) => {
  if (type === "log") return addLines(data);
  // After a restart of the app the token of this page is worthless.
  if (state && data.app.launch !== state.app.launch) return location.reload();
  state = data;
  render();
}, {
  events: ["state", "log"],
  maxRetryDelayMs: 5000,
  onState: (now) => {
    if (now === "open") {
      clearTimeout(lost);
      lost = null;
      $("offline").hidden = true;
    } else if (now === "reconnecting") {
      lost ??= setTimeout(() => { $("offline").hidden = false; }, 1500); // not for a short break
    }
  },
});
setInterval(render, 1000); // the durations
