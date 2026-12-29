// What the page says, as plain functions without a document, so that
// tests/web/view.test.mjs can check the wording rules.

const DAY = 24 * 3600 * 1000;
export const EXPIRY_WARNING_DAYS = 30;

export function duration(ms) {
  const s = Math.max(0, Math.floor(ms / 1000));
  if (s < 60) return `${s} s`;
  if (s < 3600) return `${Math.floor(s / 60)} min`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`;
  const days = Math.floor(s / 86400);
  return `${days} ${days === 1 ? "day" : "days"} ${Math.floor((s % 86400) / 3600)} h`;
}

export function bytes(n) {
  if (n < 1000) return `${n} B`;
  let unit = -1;
  do { n /= 1000; unit += 1; } while (n >= 999.5 && unit < 4);
  return `${n < 10 ? n.toFixed(1) : Math.round(n)} ${["kB", "MB", "GB", "TB", "PB"][unit]}`;
}

export function list(items, max = 3) {
  if (items.length <= max) return items.join(", ");
  return `${items.slice(0, max).join(", ")} and ${items.length - max} more`;
}

/** Formats a timestamp as one explicit UTC instant. */
export function formatInstant(date) {
  const d = new Date(date);
  if (Number.isNaN(d.getTime())) return String(date ?? "");
  return d.toISOString().replace("T", " ").replace(/\.\d{3}Z$/, " UTC");
}

/** Shortens a long hex key fingerprint while keeping prefix and suffix recognizable. */
export function shortFingerprint(hex) {
  const value = String(hex ?? "").trim();
  if (value.length <= 24) return value;
  return `${value.slice(0, 16)}…${value.slice(-8)}`;
}

/** How long an identity is still valid, and how loudly to say so. */
export function expiry(date, now) {
  const left = new Date(date).getTime() - now;
  if (left <= 0) return { tone: "error", text: "expired" };
  const days = Math.floor(left / DAY);
  const text = days === 0 ? "less than 24 hours left" : `${days} ${days === 1 ? "day" : "days"} left`;
  return { tone: days < EXPIRY_WARNING_DAYS ? "attention" : "", text };
}

export function isIdentityRevoked(status) {
  return status?.state === "failed" && /revoked/i.test(status.error || "");
}

export function needsReplacement(status) {
  return status?.state === "failed" && /revoked|identity has expired|certificate has expired/i.test(status.error || "");
}

export function identityExpiryBadge(expires, status, now) {
  if (isIdentityRevoked(status)) return { tone: "error", text: "revoked" };
  return expiry(expires, now);
}

/** Plain-word status and remediation guidance for one registered client key entry. */
export function keyStatus(entry, now) {
  if (!entry) return { tone: "", badge: "", detail: "" };
  switch (entry.state) {
    case "missing":
      return {
        tone: "error",
        badge: "Missing",
        detail: entry.error || "Key file not found. Check the path or restore the file.",
      };
    case "insecure":
      return {
        tone: "error",
        badge: "Insecure permissions",
        detail: entry.error || "Fix ownership or restrict permissions with chmod 600.",
      };
    case "invalid":
      return {
        tone: "error",
        badge: "Invalid file",
        detail: entry.error || "This file is not a valid client key file.",
      };
    case "expired":
      return {
        tone: "error",
        badge: "Expired",
        detail: entry.error || "This identity has expired. Issue a replacement with okproxy ca issue-client --replace.",
      };
  }
  if (entry.serverState === "refused") {
    const fix = entry.managed
      ? "The server rejected this key as revoked or unknown. Export the latest registry on the server with “okproxy ca export”, or issue a replacement with “okproxy ca issue-client --replace” and import it below."
      : `The server rejected this key as revoked or unknown. Export the latest registry on the server with “okproxy ca export”, or issue a replacement with “okproxy ca issue-client --replace”, replace the file at ${entry.path} and press Try again; for a different path, Add then Use below.`;
    return {
      tone: "error",
      badge: "Refused by server",
      detail: fix,
    };
  }
  const exp = entry.expires ? expiry(entry.expires, now) : { tone: "", text: "" };
  if (entry.serverState === "accepted") {
    if (exp.tone === "attention") {
      return {
        tone: "attention",
        badge: "Accepted by server",
        detail: "This key expires soon. Issue a replacement and update the file before the tunnel stops.",
      };
    }
    return { tone: "good", badge: "Accepted by server", detail: "" };
  }
  // Never claim the server knows a key while it is unchecked.
  if (exp.tone === "attention") {
    return {
      tone: "attention",
      badge: "Not checked with server",
      detail: "This key expires soon. Issue a replacement and update the file before the tunnel stops.",
    };
  }
  return { tone: "", badge: "Not checked with server", detail: "" };
}

/** Basename fallback when an unreadable key file has no parsed client name. */
export function keyTitle(entry) {
  if (entry?.name) return entry.name;
  const p = String(entry?.path ?? "");
  const parts = p.split("/").filter(Boolean);
  return parts.length ? parts[parts.length - 1] : "Client key";
}

/** Returns the active registered key entry from state, if any. */
export function activeIdentityEntry(state) {
  return (state?.identities ?? []).find((e) => e.active) ?? null;
}

/** Plain-word explanation when the active key changes while a settings draft is open. */
export function settingsDraftConflict(draftName, activeEntry) {
  const from = draftName ? `“${draftName}”` : "the previous key";
  if (activeEntry) {
    const to = `“${keyTitle(activeEntry)}”`;
    return `Active key changed to ${to} while you were editing ${from}. Your unsaved draft is still shown below and will not be saved to ${to}. Discard changes to edit ${to}, or switch back to ${from}.`;
  }
  return `The active key (${from}) was removed while you were editing its settings. Your unsaved draft is still shown below. Discard changes or add a key first.`;
}

/** Plain-word message when one or more old imported private key copies could not be unlinked. */
export function pendingDeletesText(paths) {
  const items = Array.isArray(paths) ? paths.filter(Boolean) : [];
  if (items.length === 0) return "";
  if (items.length === 1) {
    return `An old imported private key copy could not be deleted and is still on disk: ${items[0]}. Fix directory permissions and choose Retry delete, or remove the file manually.`;
  }
  return `Old imported private key copies could not be deleted and are still on disk: ${items.join(", ")}. Fix directory permissions and choose Retry delete, or remove them manually.`;
}

/** Plain-word explanation when switching to a key that has no local target yet. */
export function useTargetPromptText(entry, running) {
  const name = keyTitle(entry);
  if (running) {
    return `“${name}” has no local target yet. Set its local target so OkProxy can switch without stopping the running tunnel.`;
  }
  return `“${name}” has no local target yet. Set the local address it should forward to before switching.`;
}

// Causes in the words of the tunnel client and of Go's network errors. The
// first match wins. An unknown error is shown as it is. The errors of the real
// client are in tests/web/client-errors.json.
const CAUSES = [
  [/revoked/i, "The server no longer accepts this identity: it was revoked.", "Ask for a new identity file and update or add it below."],
  [/domain-active/i, "Another client is serving this domain right now.", "Stop the tunnel there, then start it here."],
  [/session-active/i, "The server still has an earlier connection of this client.", "This normally clears up within half a minute. If not, another computer uses the same identity file: stop the tunnel there."],
  [/\bunknown\b(?! (certificate|authority|port))/i, "The server does not know this identity.", "The server may not have the newest client list yet. Install it there with “okproxy ca export”, or add the right key file."],
  [/identity has expired|certificate has expired/i, "The identity has expired.", "Ask for a new identity file and update or add it below."],
  [/in use/i, "Another program on this computer already uses this identity.", "Stop the tunnel in that program, then start it here."],
  [/\blimit\b/i, "The server has too many connections from this client.", "Wait a minute, or choose fewer parallel connections."],
  [/server certificate is not valid at this time/i, "The certificate of the server is not valid at this time.", "Check the date and time of this computer. If they are right, the server needs renewed certificates."],
  [/keys in this identity file/i, "The server has other keys than this identity file expects.", "If the server was given new keys, ask for a new identity file and update or add it below. Otherwise this may not be the real server."],
  [/not okproxy|not look like a TLS handshake/i, "Something else than okproxy answers at this address.", "Check the server address and its port."],
  [/server closed the connection/i, "The server closed the connection.", "okproxy may be restarting there. If this stays, the log of the server tells more."],
  [/no such host|server misbehaving/i, "The name of the server was not found.", "Check the internet connection and the server address."],
  [/network is unreachable|no route to host|network is down/i, "This computer has no way to the server.", "Check the internet connection."],
  [/connection refused/i, "The server is there, but okproxy does not answer.", "Check that okproxy runs on the server, and the port."],
  [/timeout|timed out|deadline exceeded/i, "The server does not answer.", "Check the internet connection, the server address and its firewall."],
  [/certificate|authority|handshake|tls:|proof/i, "The two sides could not prove their identities to each other.", "Use a key file from the same server. If it worked before, someone may be intercepting the connection."],
];

export function explain(error) {
  for (const [pattern, why, next] of CAUSES) {
    if (pattern.test(error)) return { why, next, raw: error };
  }
  return { why: error, next: "The log below may tell more.", raw: "" };
}

/** The answer at the top of the page. */
export function hero(state, now) {
  const { status, settings, identity } = state;
  const since = duration(now - new Date(status.since).getTime());
  const up = status.lanes?.filter((l) => l.state === "connected").length ?? 0;
  const all = status.lanes?.length ?? 0;
  switch (status.state) {
    case "connected":
      return {
        tone: up < all ? "attention" : "good", badge: "Connected", title: "The tunnel is up", raw: "",
        why: up < all ? `Connected for ${since}, with ${up} of ${all} connections.` : `Connected for ${since}.`, next: "",
      };
    case "connecting":
      return { tone: "attention", badge: "Connecting", title: "Connecting to the server…", ...reason(status, `Trying ${status.server} for ${since}.`) };
    case "reconnecting":
      return { tone: "attention", badge: "Reconnecting", title: "The tunnel is down for the moment", ...reason(status, `The connection broke ${since} ago.`), auto: true };
    case "failed": {
      const e = explain(status.error || "Unknown reason");
      const active = activeIdentityEntry(state);
      const replace = needsReplacement(status);
      if (replace && active && !active.managed) {
        return {
          tone: "error", badge: "Failed", title: "The tunnel is down",
          why: e.why,
          next: `Replace the file at ${active.path}, then press Try again; for a different path, Add then Use below.`,
          raw: e.raw, action: "start",
        };
      }
      return {
        tone: "error", badge: "Failed", title: "The tunnel is down",
        why: e.why, next: e.next, raw: e.raw, action: replace ? "import" : "start",
      };
    }
  }
  let next = "Press Start to make your domain reachable.";
  if (!identity) next = "Import or add a client key file, then press Start.";
  else if (!settings.target) next = "Set the local target, then press Start.";
  return { tone: "", badge: "Stopped", title: "The tunnel is stopped", why: "", next, raw: "" };
}

function reason(status, when) {
  if (!status.error) return { why: when, next: "", raw: "" };
  const e = explain(status.error);
  return { why: `${when} ${e.why}`, next: `OkProxy keeps trying. ${e.next}`, raw: e.raw };
}

/** The setup guide shows until everything needed for a start is there. */
export function setupStep(state) {
  if (!state.identity) return "identity";
  if (!state.settings.target) return "target";
  return "start";
}

/** Splits a line of Go's slog text format; other text stays as it is. */
export function logLine(text) {
  const m = /^time=(\S+) level=(\w+) msg=("(?:[^"\\]|\\.)*"|\S*)(.*)$/.exec(text);
  if (!m) return { time: "", level: "", text: text.replace(/^level=ERROR msg=/, "") };
  let message = m[3];
  if (message.startsWith('"')) {
    try { message = JSON.parse(message); } catch { /* Go escapes that JSON lacks: show them */ }
  }
  const at = new Date(m[1]);
  const pad = (n) => String(n).padStart(2, "0");
  const time = Number.isNaN(at.getTime()) ? m[1] : `${pad(at.getHours())}:${pad(at.getMinutes())}:${pad(at.getSeconds())}`;
  return { time, level: m[2], text: message + m[4] };
}

/** Times are stored in milliseconds with -1 for "no limit"; people type seconds with 0. */
export const toSeconds = (ms) => (ms < 0 ? "0" : String(ms / 1000));
export function toMs(seconds) {
  const n = Number(seconds);
  if (String(seconds).trim() === "" || !Number.isFinite(n) || n < 0) return null;
  return n === 0 ? -1 : Math.max(1, Math.round(n * 1000));
}
