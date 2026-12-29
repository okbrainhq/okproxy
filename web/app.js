import { createClient, safeErrorMessage, setFieldError, setText } from "./vendor/okcore/ok.js";
import { watchEvents } from "./vendor/okcore/live.js";
import {
  activeIdentityEntry,
  bytes,
  duration,
  expiry,
  formatInstant,
  hero,
  keyStatus,
  keyTitle,
  list,
  logLine,
  settingsDraftConflict,
  setupStep,
  shortFingerprint,
  syncSetupTargetDraft,
  toMs,
  toSeconds,
  useTargetPromptText,
} from "./view.js";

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
let foundKeys = [];
let inSetup = false;
let initialized = false;
let savingAutostart = false;
const expandedFingerprints = new Set();
const keyErrors = new Map();
let pendingUseId = "";
let pendingUseDraft = "";
let pendingUseError = "";
let focusPendingTarget = false;
let focusUseButtonForId = "";

// ---- state ----

function render() {
  if (!state) return;
  const { app, settings, identity } = state;
  const identities = state.identities ?? [];
  document.title = `${state.status.state === "connected" ? "●" : "○"} ${app.name}`;
  put("version", app.version);
  $("mode").hidden = !app.dev && !app.mock;
  put("mode", app.mock ? "Demo, not a real tunnel" : "Dev");
  put("log-file", app.logFile);

  // Enter the first-run guide only when no keys are registered yet, and keep it
  // open until the first start finishes. When keys are already registered on
  // load, show the full dashboard immediately so the Client keys list is visible.
  if (!initialized) {
    initialized = true;
    inSetup = !state.running && state.status.state !== "failed" && identities.length === 0;
  } else if (state.running || state.status.state === "failed") {
    inSetup = false;
  } else if (identities.length === 0) {
    inSetup = true;
  } else if (inSetup && (!identity || !settings.target)) {
    inSetup = true;
  }

  const warning = [state.warning, inSetup && state.identityError].filter(Boolean).join(" ");
  $("warning").hidden = !warning;
  put("warning", warning);
  $("setup").hidden = !inSetup;
  $("hero").hidden = inSetup;
  $("settings-card").hidden = inSetup;
  $("identity-card").hidden = inSetup;
  if (inSetup) {
    renderSetup();
  } else {
    syncSetupTarget(activeIdentityEntry(state), state.settings.target);
  }
  renderHero();
  renderLanes();
  renderSettings();
  renderClientKeys();
  renderFound();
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

// ---- client keys ----

let lastKeysSignature = "";
function keysSignature(identities, running) {
  return JSON.stringify({
    identities,
    running,
    expanded: [...expandedFingerprints].sort(),
    errors: [...keyErrors.entries()].sort(),
    pendingUseId,
    pendingUseError,
  });
}

function clearPendingUse() {
  pendingUseId = "";
  pendingUseDraft = "";
  pendingUseError = "";
}

function cancelPendingUse(id) {
  clearPendingUse();
  focusUseButtonForId = id;
  renderClientKeys();
}

function renderClientKeys() {
  const identities = state.identities ?? [];
  const activeIdentity = state.identity;

  if (pendingUseId) {
    const pendingEntry = identities.find((e) => e.id === pendingUseId);
    if (!pendingEntry || pendingEntry.active || pendingEntry.target) {
      clearPendingUse();
    }
  }

  $("id-ca").hidden = !activeIdentity?.caFingerprints?.pq;
  if (activeIdentity?.caFingerprints?.pq) {
    put("id-ca-pq", activeIdentity.caFingerprints.pq);
    put("id-ca-classic", activeIdentity.caFingerprints.classic);
  }

  put("registered-count", identities.length === 1 ? "1 key" : `${identities.length} keys`);
  $("registered-empty").hidden = identities.length > 0;

  for (const drop of drops) {
    setText(drop.label, "Choose a .okproxy file, or drop it here");
  }

  const sig = keysSignature(identities, state.running);
  if (sig === lastKeysSignature) return;
  lastKeysSignature = sig;

  const activeEl = document.activeElement;
  const wasEditingTarget = Boolean(activeEl?.classList?.contains("key-use-target"));
  const selStart = wasEditingTarget ? activeEl.selectionStart : null;
  const selEnd = wasEditingTarget ? activeEl.selectionEnd : null;

  const now = Date.now();
  const container = $("registered-keys");
  const nodes = identities.map((entry) => buildKeyItem(entry, now));
  container.replaceChildren(...nodes);

  if (focusPendingTarget || wasEditingTarget) {
    focusPendingTarget = false;
    const input = container.querySelector(".key-use-prompt:not([hidden]) .key-use-target");
    if (input) {
      input.focus();
      if (wasEditingTarget && selStart !== null && selEnd !== null) {
        try { input.setSelectionRange(selStart, selEnd); } catch { /* ignore */ }
      }
    }
  } else if (focusUseButtonForId) {
    const id = focusUseButtonForId;
    focusUseButtonForId = "";
    for (const item of container.children) {
      if (item.dataset.id === id) {
        item.querySelector(".key-use")?.focus();
        break;
      }
    }
  }
}

function buildKeyItem(entry, now) {
  const root = $("key-item-template").content.firstElementChild.cloneNode(true);
  const st = keyStatus(entry, now);
  root.dataset.id = entry.id;
  root.dataset.active = String(Boolean(entry.active));
  root.dataset.tone = st.tone || (entry.active && entry.state === "ok" ? "good" : "");

  root.querySelector(".key-name").textContent = keyTitle(entry);

  const badges = root.querySelector(".key-badges");
  if (entry.active) {
    badges.append(el("span", "Active", `badge ${st.tone === "error" ? "error" : "good"}`));
  }
  if (st.badge) {
    badges.append(el("span", st.badge, `badge ${st.tone}`));
  }
  badges.append(el("span", entry.managed ? "Imported copy" : "By path", "badge"));

  const notice = root.querySelector(".key-notice");
  if (st.detail) {
    notice.hidden = false;
    notice.className = `notice key-notice ${st.tone === "attention" ? "attention" : "error"}`;
    notice.textContent = st.detail;
  }

  root.querySelector(".key-path").textContent = entry.path;

  const targetEl = root.querySelector(".key-target");
  if (entry.target) {
    targetEl.textContent = entry.target;
  } else {
    targetEl.replaceChildren(el("span", "Not set yet", "muted"));
  }

  const toggleFact = (selector, show) => {
    const dd = root.querySelector(selector);
    dd.hidden = !show;
    if (dd.previousElementSibling) dd.previousElementSibling.hidden = !show;
  };
  toggleFact(".key-server", Boolean(entry.server));
  if (entry.server) root.querySelector(".key-server").textContent = entry.server;

  const domains = entry.domains ?? [];
  toggleFact(".key-domains", domains.length > 0);
  if (domains.length > 0) root.querySelector(".key-domains").textContent = domains.join(", ");

  toggleFact(".key-expires", Boolean(entry.expires));
  if (entry.expires) {
    const exp = expiry(entry.expires, now);
    const dd = root.querySelector(".key-expires");
    dd.replaceChildren(formatInstant(entry.expires), el("span", exp.text, `badge ${exp.tone}`));
  }

  const keys = entry.keys ?? [];
  toggleFact(".key-pairs", keys.length > 0);
  if (keys.length > 0) {
    const pairsEl = root.querySelector(".key-pairs");
    for (const k of keys) {
      const fpKey = `${entry.id}:${k.algorithm}`;
      const expanded = expandedFingerprints.has(fpKey);
      const row = el("div", "", "fp-row");
      const line = el("div", "", "fp-line");
      line.append(el("span", k.algorithm, "fp-alg"));
      const codeEl = el("code", expanded ? k.fingerprint : shortFingerprint(k.fingerprint), "fp-val");
      line.append(codeEl);

      const controls = el("span", "", "fp-controls");
      const toggleBtn = el("button", expanded ? "Hide" : "Expand", "quiet compact-btn");
      toggleBtn.type = "button";
      toggleBtn.setAttribute("aria-expanded", String(expanded));
      toggleBtn.setAttribute("aria-label", `${expanded ? "Collapse" : "Expand"} ${k.algorithm} fingerprint for ${keyTitle(entry)}`);
      toggleBtn.addEventListener("click", () => {
        if (expandedFingerprints.has(fpKey)) expandedFingerprints.delete(fpKey);
        else expandedFingerprints.add(fpKey);
        renderClientKeys();
      });

      const copyBtn = el("button", "Copy", "quiet compact-btn");
      copyBtn.type = "button";
      copyBtn.setAttribute("aria-label", `Copy ${k.algorithm} fingerprint for ${keyTitle(entry)}`);
      copyBtn.addEventListener("click", () => copyText(k.fingerprint, copyBtn, codeEl));

      controls.append(toggleBtn, copyBtn);
      line.append(controls);
      row.append(line);
      pairsEl.append(row);
    }
  }

  const useBtn = root.querySelector(".key-use");
  const removeBtn = root.querySelector(".key-remove");
  const hintEl = root.querySelector(".key-hint");
  const errEl = root.querySelector(".key-error");
  const useForm = root.querySelector(".key-use-prompt");
  const useNote = root.querySelector(".key-use-note");
  const useInput = root.querySelector(".key-use-target");
  const useConfirmBtn = root.querySelector(".key-use-confirm");
  const useCancelBtn = root.querySelector(".key-use-cancel");
  const useErrEl = root.querySelector(".key-use-error");

  const askingTarget = pendingUseId === entry.id && !entry.active && !entry.target;
  useBtn.hidden = Boolean(entry.active) || askingTarget;
  useBtn.classList.toggle("primary", entry.state === "ok" && entry.serverState !== "refused");
  useBtn.addEventListener("click", async () => {
    keyErrors.delete(entry.id);
    if (entry.state === "ok" && !entry.target) {
      pendingUseId = entry.id;
      pendingUseDraft = "";
      pendingUseError = "";
      focusPendingTarget = true;
      renderClientKeys();
      return;
    }
    const ok = await act(useBtn, async () => {
      const answer = await post("/api/identities/use", { id: entry.id });
      dirty = false;
      return answer;
    }, (error) => {
      if (error) {
        keyErrors.set(entry.id, error);
        renderClientKeys();
      }
    });
    if (ok) {
      clearPendingUse();
      keyErrors.delete(entry.id);
      renderSettings();
      renderClientKeys();
    }
  });

  useForm.hidden = !askingTarget;
  if (askingTarget) {
    useNote.textContent = useTargetPromptText(entry, state.running);
    useInput.value = pendingUseDraft;
    setFieldError(useInput, useErrEl, pendingUseError);
    useInput.addEventListener("input", () => {
      pendingUseDraft = useInput.value;
      if (pendingUseError) {
        pendingUseError = "";
        setFieldError(useInput, useErrEl, "");
      }
    });
    useForm.addEventListener("keydown", (event) => {
      if (event.key === "Escape") {
        event.preventDefault();
        cancelPendingUse(entry.id);
      }
    });
    useCancelBtn.addEventListener("click", () => cancelPendingUse(entry.id));
    useForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      const target = useInput.value.trim();
      if (!target) {
        pendingUseError = "Type the address of your program, for example localhost:3000.";
        setFieldError(useInput, useErrEl, pendingUseError);
        useInput.focus();
        return;
      }
      pendingUseDraft = target;
      const ok = await act(useConfirmBtn, async () => {
        const answer = await post("/api/identities/use", { id: entry.id, target });
        dirty = false;
        return answer;
      }, (error) => {
        if (error) {
          pendingUseError = error;
          setFieldError(useInput, useErrEl, error);
          useInput.focus();
        }
      });
      if (ok) {
        clearPendingUse();
        keyErrors.delete(entry.id);
        renderSettings();
        renderClientKeys();
      }
    });
  }

  if (entry.managed) {
    removeBtn.classList.add("destructive");
  }
  removeBtn.addEventListener("click", async () => {
    keyErrors.delete(entry.id);
    if (entry.active && state.running) {
      keyErrors.set(entry.id, "Stop the tunnel before removing the active key.");
      renderClientKeys();
      return;
    }
    if (entry.managed && !(await confirmRemoveManaged(entry))) return;
    const ok = await act(removeBtn, () => post("/api/identities/remove", { id: entry.id }), (error) => {
      if (error) {
        keyErrors.set(entry.id, error);
        renderClientKeys();
      }
    });
    if (ok) {
      keyErrors.delete(entry.id);
      void refreshFound();
    } else {
      // Unregister may have succeeded while the managed file was left untouched;
      // refresh state and found list so the warning banner and keys list update.
      try {
        const fresh = await client.get("/api/state");
        if (fresh?.status) { state = fresh; render(); }
      } catch { /* ignore */ }
      void refreshFound();
    }
  });

  if (entry.active && state.running) {
    hintEl.textContent = "Stop the tunnel to remove the active key.";
  } else if (!entry.managed) {
    hintEl.textContent = "Remove only unregisters; file on disk is kept.";
  } else {
    hintEl.textContent = "Imported copy stored in OkProxy.";
  }

  errEl.textContent = keyErrors.get(entry.id) ?? "";
  return root;
}

async function copyText(value, button, fallbackNode) {
  try {
    await navigator.clipboard.writeText(value);
    setText(button, "Copied");
  } catch {
    if (fallbackNode) {
      fallbackNode.textContent = value;
      getSelection().selectAllChildren(fallbackNode);
    }
    setText(button, "Selected");
  }
  setTimeout(() => setText(button, "Copy"), 1500);
}

function confirmRemoveManaged(entry) {
  const dialog = $("remove-managed");
  put("remove-managed-text", `“${keyTitle(entry)}” is an imported copy stored inside OkProxy (${entry.path}). Removing it permanently deletes OkProxy’s copy.`);
  dialog.returnValue = "cancel";
  dialog.showModal();
  return new Promise((resolve) => dialog.addEventListener("close", () => resolve(dialog.returnValue === "remove"), { once: true }));
}

// ---- found unregistered keys ----

let lastFoundSignature = "";
function renderFound() {
  const sig = JSON.stringify(foundKeys);
  if (sig === lastFoundSignature) return;
  lastFoundSignature = sig;

  for (const [wrapId, listId] of [["found-wrap", "found-list"], ["setup-found-wrap", "setup-found-list"]]) {
    $(wrapId).hidden = foundKeys.length === 0;
    const listEl = $(listId);
    const items = foundKeys.map((item) => {
      const row = el("div", "", "found-item");
      const meta = el("div", "", "found-meta");
      meta.append(el("div", item.path, "found-path"));
      if (item.name) {
        const parts = [item.name, item.server, item.domains?.length ? list(item.domains) : ""].filter(Boolean);
        meta.append(el("div", parts.join(" · "), "found-sub"));
      }
      if (item.state !== "ok" && item.error) {
        meta.append(el("div", item.error, "found-err"));
      }
      row.append(meta);
      const addBtn = el("button", "Add");
      addBtn.type = "button";
      addBtn.addEventListener("click", () => addKeyPath(item.path, addBtn, null, wrapId === "setup-found-wrap" ? $("setup-key-error") : $("found-error")));
      row.append(addBtn);
      return row;
    });
    listEl.replaceChildren(...items);
  }
}

async function refreshFound() {
  try {
    const answer = await client.get("/api/identities/found");
    foundKeys = Array.isArray(answer?.found) ? answer.found : [];
    renderFound();
  } catch {
    // Non-fatal: manual path entry and file import still work.
  }
}

async function addKeyPath(rawPath, button, input, errorEl) {
  const path = String(rawPath ?? "").trim();
  if (!path) {
    setFieldError(input, errorEl, "Enter the path to a client key file (for example ~/laptop.okproxy).");
    input?.focus();
    return false;
  }
  const ok = await act(button, () => post("/api/identities", { path }), (error) => {
    setFieldError(input, errorEl, error);
    if (error) input?.focus();
  });
  if (ok) {
    if (input) input.value = "";
    setFieldError(input, errorEl, "");
    void refreshFound();
    if (inSetup) (setupStep(state) === "target" ? $("setup-target") : $("setup-start")).focus();
  }
  return ok;
}

$("add-key-form").addEventListener("submit", (event) => {
  event.preventDefault();
  void addKeyPath($("add-key-path").value, $("add-key-submit"), $("add-key-path"), $("add-key-error"));
});
$("setup-key-form").addEventListener("submit", (event) => {
  event.preventDefault();
  void addKeyPath($("setup-key-path").value, $("setup-key-submit"), $("setup-key-path"), $("setup-key-error"));
});
$("refresh-found").addEventListener("click", () => {
  put("found-error", "");
  void refreshFound();
});

// ---- first run ----

let setupTargetIdentityId = "";
let setupTargetDirty = false;

function syncSetupTarget(active, settingsTarget) {
  const target = $("setup-target");
  const next = syncSetupTargetDraft(
    { identityId: setupTargetIdentityId, dirty: setupTargetDirty, value: target.value },
    active?.id ?? "",
    settingsTarget ?? "",
  );
  setupTargetIdentityId = next.identityId;
  setupTargetDirty = next.dirty;
  if (target.value !== next.value) target.value = next.value;
  if (next.reset) setFieldError(target, $("setup-target-error"), "");
}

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
  const active = activeIdentityEntry(state);
  put("setup-identity", id ? `${id.name}, for ${list(id.domains)}` : "");
  put("setup-server", id ? `The tunnel goes to ${state.status.server}.` : "");
  syncSetupTarget(active, state.settings.target);
}

$("setup-target").addEventListener("input", () => {
  setupTargetDirty = true;
});
$("setup-target-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const input = $("setup-target");
  const target = input.value.trim();
  if (!target) {
    setFieldError(input, $("setup-target-error"), "Type the address of your program, for example localhost:3000.");
    input.focus();
    return;
  }
  let conflictMsg = "";
  const ok = await act(
    event.submitter,
    async () => {
      const answer = await post("/api/settings", { target, identityId: setupTargetIdentityId });
      setupTargetDirty = false;
      return answer;
    },
    (error, _field, status) => {
      if (status === 409) conflictMsg = error;
      setFieldError(input, $("setup-target-error"), error);
    },
  );
  if (conflictMsg) {
    try {
      const fresh = await client.get("/api/state");
      if (fresh?.status) { state = fresh; render(); }
    } catch { /* ignore */ }
    setFieldError(input, $("setup-target-error"), conflictMsg);
  }
  if (ok && inSetup && setupStep(state) === "start") $("setup-start").focus();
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
    showError(safeErrorMessage(error, "This did not work."), error.body?.field, error.status);
    return false;
  } finally {
    if (button) button.disabled = false;
  }
}

$("import-replacement").addEventListener("click", () => {
  $("card-drop").scrollIntoView({ behavior: "smooth", block: "nearest" });
  drops[1]?.input.focus();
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
let draftIdentityId = "";
let draftIdentityName = "";

function renderSettings() {
  const { settings: s, identity } = state;
  const active = activeIdentityEntry(state);
  const currentId = active?.id ?? "";
  put("settings-scope", identity ? `Local target, server and domain overrides apply to “${identity.name}”. Other options are global.` : "Local target, server and domain overrides are stored per client key.");
  field("server").placeholder = identity?.server ?? "";
  put("server-hint", !identity ? "Leave this empty to use the address in the active key file."
    : s.server && s.server !== identity.server ? `The active key file says ${identity.server}. Empty this field to use that.`
      : `Leave this empty to use ${identity.server} from the active key file.`);
  if (dirty) {
    const stale = draftIdentityId !== currentId;
    $("settings-conflict").hidden = !stale;
    put("settings-conflict", stale ? settingsDraftConflict(draftIdentityName, active) : "");
    $("save").disabled = stale;
    $("discard").disabled = false;
    put("settings-note", !stale && state.running ? "Saving restarts the tunnel. Open requests are cut off." : "");
    return;
  }
  draftIdentityId = currentId;
  draftIdentityName = active ? keyTitle(active) : "";
  $("settings-conflict").hidden = true;
  put("settings-conflict", "");
  $("save").disabled = true;
  $("discard").disabled = true;
  const setVal = (input, val) => {
    const str = String(val);
    if (input.value !== str) input.value = str;
  };
  setVal(field("target"), s.target);
  setVal(field("server"), s.server);
  setVal(field("domains"), s.domains.join("\n"));
  setVal(field("parallelSockets"), s.parallelSockets);
  field("preserveHost").checked = s.preserveHost;
  field("multipath").checked = s.multipath;
  for (const name of TIMES) setVal(field(name), toSeconds(s[name]));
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
    identityId: draftIdentityId,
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
  let conflict = false;
  const ok = await act($("save"), async () => {
    const answer = await post("/api/settings", change);
    dirty = false;
    return answer;
  }, (error, name, status) => {
    if (error) {
      conflict = status === 409;
      settingError(name, error);
    }
  });
  if (conflict) {
    try {
      const fresh = await client.get("/api/state");
      if (fresh?.status) { state = fresh; render(); }
    } catch { /* ignore */ }
  } else {
    renderSettings();
  }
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
    drop.input.disabled = true;
    // The file is JSON itself and goes out unchanged; the app checks it.
    await client.post("/api/identity", await file.text(), { headers: { "Content-Type": "application/json" } });
    state = await client.get("/api/state");
    render();
    void refreshFound();
    if (inSetup) (setupStep(state) === "target" ? $("setup-target") : $("setup-start")).focus();
  } catch (error) {
    showError(safeErrorMessage(error, "The file could not be read."));
  } finally {
    drop.input.disabled = false;
    drop.input.value = ""; // the same file can be chosen again
  }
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

// Load initial state and discovered keys immediately on page open.
void (async () => {
  try {
    const initial = await client.get("/api/state");
    if (initial?.status && !state) {
      state = initial;
      render();
    }
  } catch {
    // SSE will deliver state once connected.
  }
})();
void refreshFound();
document.addEventListener("visibilitychange", () => {
  if (!document.hidden) void refreshFound();
});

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
