// Checks what the app's page says. Needs only Node:
//   node --test tests/web/view.test.mjs
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { activeIdentityEntry, bytes, duration, expiry, explain, formatInstant, hero, identityExpiryBadge, isIdentityRevoked, keyStatus, keyTitle, list, logLine, needsReplacement, settingsDraftConflict, setupStep, shortFingerprint, syncSetupTargetDraft, toMs, toSeconds, useTargetPromptText } from "../../web/view.js";

const read = (name) => readFileSync(new URL(`../../web/${name}`, import.meta.url), "utf8");
const NOW = Date.parse("2027-01-10T12:00:00Z");
const DAY = 86400000;
const lane = (state) => ({ name: "default", state, since: "2027-01-10T11:59:00Z", rttMs: 20 });
const state = (status, more = {}) => ({
  status: { since: "2027-01-10T11:58:00Z", server: "t.example.com:9443", lanes: [], ...status },
  settings: { target: "localhost:3000" }, identity: { name: "laptop" }, ...more,
});

test("sizes and times", () => {
  assert.deepEqual([0, 999, 1000, 45600, 999600, 1.4e6, 3e15].map(bytes), ["0 B", "999 B", "1.0 kB", "46 kB", "1.0 MB", "1.4 MB", "3.0 PB"]);
  assert.deepEqual([-5, 59e3, 61e3, 3.7e6, DAY, 2 * DAY + 3.6e6].map(duration), ["0 s", "59 s", "1 min", "1 h 1 min", "1 day 0 h", "2 days 1 h"]);
  assert.equal(list(["a", "b", "c", "d", "e"]), "a, b, c and 2 more");
  assert.deepEqual([toMs("30"), toMs("0.5"), toMs("0"), toMs(""), toMs("-1"), toMs("x")], [30000, 500, -1, null, null, null]);
  assert.deepEqual([toSeconds(-1), toSeconds(1500)], ["0", "1.5"]);
});

test("the expiry warning starts 30 days before the end", () => {
  const at = (ms) => expiry(new Date(NOW + ms).toISOString(), NOW);
  assert.equal(at(30 * DAY).tone, "");
  assert.deepEqual(at(30 * DAY - 1), { tone: "attention", text: "29 days left" });
  assert.equal(at(DAY).text, "1 day left");
  assert.equal(at(23 * 3600 * 1000).text, "less than 24 hours left");
  assert.equal(at(1000).text, "less than 24 hours left");
  assert.deepEqual(at(0), { tone: "error", text: "expired" });
  assert.equal(formatInstant("2027-12-28T20:00:00Z"), "2027-12-28 20:00:00 UTC");
  assert.equal(formatInstant("2027-12-29T01:30:00+05:30"), "2027-12-28 20:00:00 UTC");
});

test("the top of the page tells whether the tunnel is up, why not, and what to do", () => {
  assert.equal(hero(state({ state: "connected", lanes: [lane("connected")] }), NOW).tone, "good");
  const partly = hero(state({ state: "connected", lanes: [lane("connected"), lane("connecting")] }), NOW);
  assert.equal(partly.tone, "attention");
  assert.match(partly.why, /1 of 2/);
  const failed = hero(state({ state: "failed", error: "the server refused this identity: revoked" }), NOW);
  assert.equal(failed.title, "The tunnel is down");
  assert.equal(failed.action, "import");
  assert.match(failed.why, /revoked/);
  assert.match(failed.next, /new identity file/);
  assert.equal(isIdentityRevoked({ state: "failed", error: "the server refused this identity: revoked" }), true);
  assert.equal(needsReplacement({ state: "failed", error: "invalid configuration: the identity has expired on 2026-11-30" }), true);
  assert.equal(hero(state({ state: "failed", error: "init rejected: domain-active" }), NOW).action, "start");
  assert.deepEqual(
    identityExpiryBadge(new Date(NOW + 364 * DAY).toISOString(), { state: "failed", error: "the server refused this identity: revoked" }, NOW),
    { tone: "error", text: "revoked" },
  );
  assert.deepEqual(
    identityExpiryBadge(new Date(NOW + 364 * DAY).toISOString(), { state: "connected" }, NOW),
    { tone: "", text: "364 days left" },
  );
  const again = hero(state({ state: "reconnecting", error: "dial tcp: connection refused" }), NOW);
  assert.match(again.why, /broke 2 min ago/);
  assert.match(again.next, /keeps trying/);
  assert.match(hero(state({ state: "stopped" }), NOW).next, /Press Start/);
  assert.match(hero(state({ state: "stopped" }, { identity: null }), NOW).next, /Import/);
  assert.match(hero(state({ state: "stopped" }, { settings: { target: "" } }), NOW).next, /target/);
});

test("known errors get an explanation, unknown ones stay visible", () => {
  for (const [error, why] of [
    ["init rejected: unknown", /does not know/],
    ["init rejected: domain-active", /Another client/],
    ["init rejected: limit", /too many/],
    ["this identity is already in use by OkBrainCC (pid 5)", /Another program/],
    ["dial tcp: lookup x: no such host", /name of the server/],
    ["dial tcp 1.2.3.4:9443: i/o timeout", /does not answer/],
    ["x509: certificate signed by unknown authority", /prove their identities/],
    ["The identity has expired. Import a new identity file.", /expired/],
  ]) {
    assert.match(explain(error).why, why, error);
    assert.equal(explain(error).raw, error);
  }
  assert.deepEqual(explain("strange thing").why, "strange thing");
});

// internal/client/errors_test.go makes each of these errors happen.
test("the errors of the tunnel client are explained", () => {
  const errors = JSON.parse(readFileSync(new URL("client-errors.json", import.meta.url), "utf8"));
  assert.ok(Object.keys(errors).length > 15);
  for (const [name, { error, page }] of Object.entries(errors)) {
    const { why, raw } = explain(error);
    if (page) assert.ok(why.includes(page) && raw === error, `${name}: ${why}`);
    else assert.equal(why, error, name); // new to the page: shown as it is
  }
});

test("the setup guide asks for one thing at a time", () => {
  assert.equal(setupStep(state({}, { identity: null, settings: { target: "" } })), "identity");
  assert.equal(setupStep(state({}, { settings: { target: "" } })), "target");
  assert.equal(setupStep(state({})), "start");
});

test("client key fingerprints and status wording", () => {
  const full = "0123456789abcdef".repeat(6);
  assert.equal(shortFingerprint(full), "0123456789abcdef…89abcdef");
  assert.equal(shortFingerprint("abcdef"), "abcdef");

  assert.equal(keyTitle({ name: "app1", path: "/home/me/app1.okproxy" }), "app1");
  assert.equal(keyTitle({ name: "", path: "/home/me/missing.okproxy" }), "missing.okproxy");

  const unchecked = keyStatus({ state: "ok", serverState: "unchecked", expires: new Date(NOW + 90 * DAY).toISOString() }, NOW);
  assert.equal(unchecked.tone, "");
  assert.match(unchecked.badge, /Not checked with server/);
  assert.doesNotMatch(unchecked.badge, /accepted|registered on server/i);

  const accepted = keyStatus({ state: "ok", serverState: "accepted", expires: new Date(NOW + 90 * DAY).toISOString() }, NOW);
  assert.equal(accepted.tone, "good");
  assert.equal(accepted.badge, "Accepted by server");

  const refused = keyStatus({ state: "ok", serverState: "refused", managed: true, path: "/state/identities/a.okproxy", expires: new Date(NOW + 90 * DAY).toISOString() }, NOW);
  assert.equal(refused.tone, "error");
  assert.equal(refused.badge, "Refused by server");
  assert.match(refused.detail, /okproxy ca export/);
  assert.match(refused.detail, /import it below/);

  const refusedPath = keyStatus({ state: "ok", serverState: "refused", managed: false, path: "/home/me/app1.okproxy", expires: new Date(NOW + 90 * DAY).toISOString() }, NOW);
  assert.equal(refusedPath.tone, "error");
  assert.match(refusedPath.detail, /replace the file at \/home\/me\/app1\.okproxy/);
  assert.match(refusedPath.detail, /Add then Use/);

  // N2: hero action for revoked by-path vs managed key.
  const revokedByPath = hero(state(
    { state: "failed", error: "the server refused this identity: revoked" },
    { identities: [{ id: "k1", path: "/home/me/app1.okproxy", managed: false, active: true }] },
  ), NOW);
  assert.equal(revokedByPath.action, "start");
  assert.match(revokedByPath.next, /Replace the file at \/home\/me\/app1\.okproxy, then press Try again; for a different path, Add then Use/);

  const revokedManaged = hero(state(
    { state: "failed", error: "the server refused this identity: revoked" },
    { identities: [{ id: "k2", path: "/state/identities/abc.okproxy", managed: true, active: true }] },
  ), NOW);
  assert.equal(revokedManaged.action, "import");

  // B2 helper wording and setup target draft sync.
  assert.equal(activeIdentityEntry({ identities: [{ id: "a", active: false }, { id: "b", active: true }] })?.id, "b");
  assert.match(settingsDraftConflict("alice", { name: "bob", path: "/home/me/bob.okproxy" }), /Active key changed to “bob” while you were editing “alice”/);
  assert.match(settingsDraftConflict("alice", null), /active key \(“alice”\) was removed/);

  // B2 recheck: saving A at localhost:1111 then switching to targetless B resets value, dirty, and id together.
  assert.deepEqual(
    syncSetupTargetDraft({ identityId: "A", dirty: false, value: "localhost:1111" }, "B", ""),
    { identityId: "B", dirty: false, value: "", reset: true },
  );
  assert.deepEqual(
    syncSetupTargetDraft({ identityId: "A", dirty: true, value: "localhost:1111" }, "B", "localhost:2222"),
    { identityId: "B", dirty: false, value: "localhost:2222", reset: true },
  );
  // Editing the same active key preserves the user's draft.
  assert.deepEqual(
    syncSetupTargetDraft({ identityId: "A", dirty: true, value: "localhost:1111" }, "A", ""),
    { identityId: "A", dirty: true, value: "localhost:1111", reset: false },
  );

  for (const [st, badge] of [
    ["missing", "Missing"],
    ["insecure", "Insecure permissions"],
    ["invalid", "Invalid file"],
    ["expired", "Expired"],
  ]) {
    const out = keyStatus({ state: st, error: "how to fix" }, NOW);
    assert.equal(out.tone, "error");
    assert.equal(out.badge, badge);
    assert.equal(out.detail, "how to fix");
  }

  assert.match(useTargetPromptText({ name: "app2", path: "/home/me/app2.okproxy" }, true), /app2.*without stopping the running tunnel/);
  assert.match(useTargetPromptText({ name: "app2", path: "/home/me/app2.okproxy" }, false), /app2.*local address/);
});

test("log lines", () => {
  const l = logLine('time=2027-01-10T12:00:00Z level=WARN msg="lost \\"it\\"" attempt=2');
  assert.deepEqual([l.level, l.text], ["WARN", 'lost "it" attempt=2']);
  assert.match(l.time, /^\d\d:\d\d:\d\d$/);
  assert.equal(logLine("free text").text, "free text");
});

test("the page follows its own content security policy", () => {
  const html = read("index.html");
  assert.doesNotMatch(html, /<script(?![^>]*\bsrc=)|<style|\son\w+=|\sstyle=|https?:\/\//);
  assert.match(html, /ML-KEM-1024 \+ P-384 key exchange, ML-DSA-87 \+ P-384 identity/);
  assert.match(html, /id="import-replacement"[^>]*>Import replacement</);
  assert.match(html, /<dt>Certificate expiry<\/dt>/);
  assert.match(html, /<dt>Local target<\/dt><dd class="key-target"><\/dd>/);
  assert.match(html, /class="key-use-prompt fields"/);
  assert.doesNotMatch(html, /<dt>Valid until<\/dt>/);
  assert.match(html, /OkProxy remembers paths\. Only imported copies are stored here\. Keep the original file for keys added by path\./);
  assert.doesNotMatch(html, /Registered keys are stored in this app/);
  assert.match(html, /id="settings-conflict"/);
  assert.doesNotMatch(html, /id="pending-deletes"|id="retry-deletes"/);
  assert.doesNotMatch(read("app.js"), /\/api\/identities\/cleanup|pendingDeletes/);
  assert.match(read("app.js"), /identityId:\s*draftIdentityId/);
  assert.match(read("app.js"), /identityId:\s*setupTargetIdentityId/);
  assert.match(read("app.js"), /syncSetupTargetDraft/);
  assert.match(read("app.js"), /drops\[1\]\?\.input\.focus\(\)/);
  assert.doesNotMatch(read("app.js"), /import-replacement"[\s\S]{0,120}add-key-path/);
  assert.match(html, /<code class="cmd">okproxy ca issue-client<\/code>/);
  assert.match(read("app.css"), /code\.cmd\s*\{[^}]*display:\s*inline-block[^}]*white-space:\s*nowrap/);
  assert.match(html, /Current log: <span id="log-file"><\/span>.*rotated logs/);
  assert.doesNotMatch(html, /All of it:/);
  for (const name of ["app.js", "view.js"]) assert.doesNotMatch(read(name), /innerHTML|insertAdjacentHTML|\beval\(/);
  for (const name of ["app.css", "vendor/okcore/ok-theme.css"]) assert.doesNotMatch(read(name), /@import|url\(\s*["']?(?!\.)/);
  // Every id that the script asks for exists.
  const ids = new Set([...html.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]));
  for (const [, id] of read("app.js").matchAll(/(?:\$|put)\("([^"]+)"/g)) assert.ok(ids.has(id), id);
});

test("setup and settings drafts keep value, dirty flag and key id bound on active key change", () => {
  const appURL = new URL("../../web/app.js", import.meta.url).href;
  const htmlPath = fileURLToPath(new URL("../../web/index.html", import.meta.url));
  const script = `
    import assert from "node:assert/strict";
    import { readFileSync } from "node:fs";

    const html = readFileSync(${JSON.stringify(htmlPath)}, "utf8");
    const ids = [...html.matchAll(/\\sid="([^"]+)"/g)].map((m) => m[1]);

    class FakeClassList {
      constructor() { this.set = new Set(); }
      add(...xs) { xs.forEach((x) => this.set.add(x)); }
      remove(...xs) { xs.forEach((x) => this.set.delete(x)); }
      toggle(x, on) { if (on === undefined) on = !this.set.has(x); if (on) this.set.add(x); else this.set.delete(x); }
      contains(x) { return this.set.has(x); }
    }

    class FakeEl {
      constructor(tag = "div", id = "") {
        this.tagName = tag.toUpperCase();
        this.id = id;
        this.hidden = false;
        this.disabled = false;
        this.checked = false;
        this.value = "";
        this.textContent = "";
        this.className = "";
        this.dataset = {};
        this.attrs = new Map();
        this.children = [];
        this.childNodes = this.children;
        this.classList = new FakeClassList();
        this.listeners = new Map();
        this.files = [];
        this.elements = {};
        this.content = { firstElementChild: this };
      }
      setAttribute(k, v) { this.attrs.set(k, String(v)); }
      removeAttribute(k) { this.attrs.delete(k); }
      getAttribute(k) { return this.attrs.get(k) ?? null; }
      addEventListener(type, fn) {
        if (!this.listeners.has(type)) this.listeners.set(type, []);
        this.listeners.get(type).push(fn);
      }
      async dispatch(type, ev = {}) {
        const event = { target: this, currentTarget: this, preventDefault() {}, ...ev };
        for (const fn of this.listeners.get(type) ?? []) await fn(event);
      }
      focus() { document.activeElement = this; }
      append(...nodes) { this.children.push(...nodes); }
      appendChild(n) { this.children.push(n); return n; }
      replaceChildren(...nodes) { this.children = [...nodes]; this.childNodes = this.children; }
      cloneNode() { return makeTemplateNode(this.id); }
      querySelector(sel) { return this._bySel?.get(sel) ?? new FakeEl("span"); }
      querySelectorAll() { return []; }
      contains() { return false; }
      scrollIntoView() {}
      get lastChild() { return this.children[this.children.length - 1]; }
      remove() {}
    }

    function makeTemplateNode(id) {
      const root = new FakeEl("div");
      root._bySel = new Map();
      const sels = id === "drop-template"
        ? ["input", ".drop-label", ".error-text"]
        : [".key-name", ".key-badges", ".key-notice", ".key-path", ".key-target", ".key-server", ".key-domains", ".key-expires", ".key-pairs", ".key-use", ".key-remove", ".key-hint", ".key-error", ".key-use-prompt", ".key-use-note", ".key-use-target", ".key-use-confirm", ".key-use-cancel", ".key-use-error"];
      for (const s of sels) root._bySel.set(s, new FakeEl("div"));
      return root;
    }

    const byId = new Map();
    for (const id of ids) byId.set(id, new FakeEl("div", id));
    const settingsForm = byId.get("settings");
    for (const name of ["target", "server", "domains", "parallelSockets", "preserveHost", "multipath", "targetTimeoutMs", "targetKeepaliveMs"]) {
      settingsForm.elements[name] = new FakeEl("input");
      settingsForm.elements[name].name = name;
    }

    globalThis.document = {
      title: "",
      hidden: false,
      activeElement: null,
      getElementById: (id) => byId.get(id),
      querySelector: (sel) => sel.includes("okproxy-token") ? { content: "tok" } : null,
      createElement: (tag) => new FakeEl(tag),
      addEventListener() {},
    };
    globalThis.window = { addEventListener() {}, location: { reload() {} } };
    globalThis.location = globalThis.window.location;
    globalThis.setInterval = () => 1;
    globalThis.clearInterval = () => {};

    let sseListeners = new Map();
    globalThis.EventSource = class {
      constructor() { globalThis._es = this; }
      addEventListener(type, fn) { sseListeners.set(type, fn); }
      close() {}
    };

    const makeState = (activeId, target, running = false) => ({
      app: { name: "OkProxy", version: "test", dev: false, mock: false, logFile: "/tmp/log", launch: 1 },
      status: { state: running ? "connected" : "stopped", since: "2027-01-10T11:58:00Z", server: "t.example.com:9443", target, domains: ["a.example.com"], lanes: [] },
      running,
      autostart: false,
      settings: { server: "", target, domains: [], preserveHost: false, multipath: false, parallelSockets: 1, targetTimeoutMs: 30000, targetKeepaliveMs: 3600000, autostart: false },
      identity: activeId ? { name: "key-" + activeId, server: "t.example.com:9443", domains: [activeId + ".example.com"] } : null,
      identities: activeId ? [{ id: activeId, path: "/tmp/" + activeId + ".okproxy", managed: false, active: true, state: "ok", error: "", name: "key-" + activeId, server: "t.example.com:9443", target, domains: [activeId + ".example.com"], expires: "2028-01-10T00:00:00Z", serial: "1", keys: [], serverState: "unchecked" }] : [],
    });

    const posts = [];
    let currentState = makeState("", "", false);
    globalThis.fetch = async (url, opts = {}) => {
      if (url === "/api/identities/found") return { ok: true, status: 200, headers: new Headers({ "content-type": "application/json" }), text: async () => JSON.stringify({ found: [] }) };
      if (url === "/api/state") return { ok: true, status: 200, headers: new Headers({ "content-type": "application/json" }), text: async () => JSON.stringify(currentState) };
      if (url === "/api/settings") {
        const body = JSON.parse(opts.body);
        posts.push(body);
        currentState = makeState(body.identityId, body.target ?? currentState.settings.target, currentState.running);
        return { ok: true, status: 200, headers: new Headers({ "content-type": "application/json" }), text: async () => JSON.stringify(currentState) };
      }
      throw new Error("unexpected fetch " + url);
    };

    await import(${JSON.stringify(appURL)});
    await new Promise((r) => setTimeout(r, 20));
    const emitState = (st) => {
      currentState = st;
      sseListeners.get("state")({ data: JSON.stringify(st) });
    };

    // 1. Setup B2: save A at localhost:1111, focus #setup-target, switch to targetless B, submit without editing.
    emitState(makeState("A", "", false));
    const setupTarget = byId.get("setup-target");
    setupTarget.focus();
    setupTarget.value = "localhost:1111";
    await setupTarget.dispatch("input");
    await byId.get("setup-target-form").dispatch("submit", { submitter: null });
    assert.deepEqual(posts, [{ target: "localhost:1111", identityId: "A" }]);

    // Re-focus #setup-target (submit moved focus to #setup-start), then switch to targetless B.
    setupTarget.focus();
    assert.equal(document.activeElement, setupTarget);
    emitState(makeState("B", "", false));
    assert.equal(setupTarget.value, "", "setup target value must reset on active key change even when focused");
    await byId.get("setup-target-form").dispatch("submit", { submitter: null });
    assert.equal(posts.length, 1, "submitting without editing after switch to targetless B must NOT post A's target to B");

    // 2. Setup dirty + focused: typing for B then active key changes to C resets value, dirty, and id together.
    setupTarget.focus();
    setupTarget.value = "localhost:2222";
    await setupTarget.dispatch("input");
    emitState(makeState("C", "localhost:3333", false));
    assert.equal(setupTarget.value, "localhost:3333");
    await byId.get("setup-target-form").dispatch("submit", { submitter: null });
    assert.deepEqual(posts[1], { target: "localhost:3333", identityId: "C" });

    // 3. Settings form: clean focused field updates value + id together on active key change.
    emitState(makeState("A", "localhost:1111", true));
    const sTarget = settingsForm.elements.target;
    sTarget.focus();
    assert.equal(sTarget.value, "localhost:1111");
    emitState(makeState("B", "", false));
    assert.equal(sTarget.value, "", "clean settings target must reset on active key change even when focused");
    assert.equal(byId.get("save").disabled, true);

    // 4. Settings form: dirty draft stays visible with conflict banner and disabled Save until Discard.
    sTarget.value = "localhost:4444";
    await settingsForm.dispatch("input");
    emitState(makeState("A", "localhost:1111", false));
    assert.equal(sTarget.value, "localhost:4444");
    assert.equal(byId.get("settings-conflict").hidden, false);
    assert.equal(byId.get("save").disabled, true);
    await byId.get("discard").dispatch("click");
    assert.equal(sTarget.value, "localhost:1111");
    assert.equal(byId.get("settings-conflict").hidden, true);
  `;
  execFileSync(process.execPath, ["--input-type=module", "-e", script], { stdio: "inherit" });
});

test("vendored OkCore files are unchanged", () => {
  const dir = "vendor/okcore/";
  const sums = read(`${dir}SHA256SUMS`).trim().split("\n").map((line) => line.split(/\s+/));
  for (const [sum, name] of sums) assert.equal(createHash("sha256").update(read(dir + name)).digest("hex"), sum, name);
  const files = readdirSync(new URL(`../../web/${dir}`, import.meta.url)).filter((f) => !["SHA256SUMS", "UPSTREAM_SHA"].includes(f));
  assert.deepEqual(files.sort(), sums.map(([, name]) => name).sort());
  assert.match(read(`${dir}UPSTREAM_SHA`), /^[0-9a-f]{40}\n$/);
});
