#!/usr/bin/env python3
"""Fake `okproxy app --menu` child for development and automated tests.

Implements the wire contract documented in spec/architecture-v2.md,
ref/menu-contract.md, and spec/client-keys-v1.md.
"""

import http.server
import json
import os
import signal
import sys
import threading
import time


def emit(obj):
    sys.stdout.write(json.dumps(obj, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def record(path, event):
    if not path:
        return
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(event, separators=(",", ":")) + "\n")


def parse_args(argv):
    opts = {
        "menu": False,
        "dev": False,
        "port": 0,
        "state_dir": None,
        "mock": None,
        "script_mode": os.environ.get("OKPROXY_FAKE_MODE", "normal"),
        "record_file": os.environ.get("OKPROXY_FAKE_RECORD", ""),
        "marker_file": os.environ.get("OKPROXY_FAKE_MARKER", ""),
        "serve_http": os.environ.get("OKPROXY_FAKE_SERVE_HTTP", "") == "1",
    }
    i = 0
    # Accept optional leading "app" subcommand like the real okproxy binary.
    if i < len(argv) and argv[i] == "app":
        i += 1
    while i < len(argv):
        arg = argv[i]
        if arg == "--menu":
            opts["menu"] = True
        elif arg == "--dev":
            opts["dev"] = True
        elif arg == "--print-url":
            pass
        elif arg == "--port" and i + 1 < len(argv):
            i += 1
            opts["port"] = int(argv[i])
        elif arg.startswith("--port="):
            opts["port"] = int(arg.split("=", 1)[1])
        elif arg == "--state-dir" and i + 1 < len(argv):
            i += 1
            opts["state_dir"] = argv[i]
        elif arg.startswith("--state-dir="):
            opts["state_dir"] = arg.split("=", 1)[1]
        elif arg == "--mock":
            opts["mock"] = "connected"
        elif arg.startswith("--mock="):
            opts["mock"] = arg.split("=", 1)[1]
        elif arg == "--script-mode" and i + 1 < len(argv):
            i += 1
            opts["script_mode"] = argv[i]
        elif arg == "--record-file" and i + 1 < len(argv):
            i += 1
            opts["record_file"] = argv[i]
        elif arg == "--serve-http":
            opts["serve_http"] = True
        else:
            sys.stderr.write(f"okproxy app: unknown flag {arg}\n")
            sys.exit(2)
        i += 1
    return opts


def start_http_server(port):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"<!doctype html><title>OkProxy Fake UI</title><h1>OkProxy Fake Backend</h1>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
    actual_port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, actual_port


def make_large_identities(count=64, pad_bytes=24000):
    entries = []
    # Distribute padding into long domain names to produce a realistic large
    # status payload (~1.6 MiB for 64 keys) that stays under 2 MiB.
    pad_domain = "d" * max(16, pad_bytes // 10) + ".example.com"
    for i in range(count):
        entries.append(
            {
                "id": f"key-{i:02d}",
                "path": f"/Users/tester/.okproxy-keys/client-{i:02d}.okproxy",
                "managed": False,
                "active": i == 0,
                "state": "ok",
                "error": "",
                "name": f"client-{i:02d}",
                "server": "t.example.com:9443",
                "target": f"localhost:{3000 + i}",
                "domains": [f"c{i:02d}-{j}.{pad_domain}" for j in range(10)],
                "expires": "2027-12-28T00:00:00Z",
                "serial": f"{i:032x}",
                "keys": [
                    {"algorithm": "ML-DSA-87", "fingerprint": "a" * 96},
                    {"algorithm": "ECDSA P-384", "fingerprint": "b" * 96},
                ],
                "serverState": "unchecked",
            }
        )
    return entries


def main():
    opts = parse_args(sys.argv[1:])
    mode = opts["script_mode"]
    rec = opts["record_file"]
    state_dir = opts["state_dir"]
    if state_dir:
        os.makedirs(state_dir, exist_ok=True)

    record(rec, {"event": "started", "pid": os.getpid(), "argv": sys.argv[1:], "mode": mode})

    if mode == "exit-bad-args":
        sys.stderr.write("okproxy app: invalid flag --bogus\n")
        sys.exit(2)

    if mode == "exit-lock":
        emit({"error": "Another OkProxy instance holds app.lock."})
        sys.stderr.write("okproxy app: app.lock is already held\n")
        sys.exit(3)

    if mode == "crash-always":
        emit({"error": "Simulated fatal backend crash."})
        sys.stderr.write("simulated crash\n")
        sys.exit(1)

    if mode == "hang-on-eof":
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
    else:
        def on_sig(signum, _frame):
            record(rec, {"event": "signal", "signum": signum})
            sys.exit(0)

        signal.signal(signal.SIGTERM, on_sig)
        signal.signal(signal.SIGINT, on_sig)

    port = opts["port"] if opts["port"] > 0 else (4782 if opts["dev"] else 4781)
    httpd = None
    if opts["serve_http"]:
        bind_port = opts["port"] if opts["port"] > 0 else 0
        httpd, port = start_http_server(bind_port)

    # Load or track settings in state_dir if provided.
    settings_path = os.path.join(state_dir, "settings.json") if state_dir else None
    stored_settings = {}
    if settings_path and os.path.exists(settings_path):
        with open(settings_path, "r", encoding="utf-8") as f:
            stored_settings = json.load(f)

    has_identity = mode not in ("no-identity",)
    stored_autostart = bool(stored_settings.get("autostart", False))
    server_addr = stored_settings.get("server", "t.example.com:9443") if has_identity else stored_settings.get("server", "")
    target_addr = stored_settings.get("target", "localhost:3000")
    domains = stored_settings.get("domains", ["app.example.com"] if has_identity else [])

    initial_state = "stopped"
    initial_error = ""
    if opts["mock"]:
        initial_state = opts["mock"]
        if initial_state == "failed":
            initial_error = "Identity was revoked."
    elif has_identity and stored_autostart:
        initial_state = "connected"

    include_identities = mode != "no-identities-field"
    identities = []
    if mode == "keys-demo":
        identities = [
            {
                "id": "k1",
                "path": "/Users/tester/.okproxy-keys/alpha.okproxy",
                "managed": False,
                "active": True,
                "state": "ok",
                "error": "",
                "name": "alpha",
                "server": "t.example.com:9443",
                "target": "localhost:3000",
                "domains": ["alpha.example.com"],
                "expires": "2027-12-28T00:00:00Z",
                "serial": "00000000000000000000000000000001",
                "keys": [],
                "serverState": "accepted",
            },
            {
                "id": "k2",
                "path": "/Users/tester/.okproxy-keys/beta.okproxy",
                "managed": False,
                "active": False,
                "state": "ok",
                "error": "",
                "name": "beta",
                "server": "t.example.com:9443",
                "target": "",
                "domains": ["beta.example.com"],
                "expires": "2027-12-28T00:00:00Z",
                "serial": "00000000000000000000000000000002",
                "keys": [],
                "serverState": "unchecked",
            },
            {
                "id": "k3",
                "path": "/Users/tester/.okproxy-keys/broken.okproxy",
                "managed": False,
                "active": False,
                "state": "insecure",
                "error": "/Users/tester/.okproxy-keys/broken.okproxy is readable by group or others (mode 0644). Restrict it with: chmod 600 /Users/tester/.okproxy-keys/broken.okproxy",
                "name": "broken",
                "server": "",
                "target": "",
                "domains": [],
                "expires": "",
                "serial": "",
                "keys": [],
                "serverState": "unchecked",
            },
        ]
    elif mode == "large-64-keys":
        identities = make_large_identities(count=64, pad_bytes=24000)

    state = {
        "state": initial_state,
        "error": initial_error,
        "reconnects": 0,
        "server": server_addr,
        "target": target_addr,
        "name": (identities[0]["name"] if identities else ("macbook" if has_identity else "")),
        "domains": domains,
        "autostart": stored_autostart,
    }

    def make_status():
        lanes = []
        if state["state"] == "connected":
            lanes = [
                {
                    "name": "default#1",
                    "state": "connected",
                    "since": "2026-12-28T18:30:00.123456789Z",
                    "rttMs": 18.4,
                },
                {
                    "name": "default#2",
                    "state": "connected",
                    "since": "2026-12-28T18:30:00.987654321+05:30",
                    "rttMs": 21.2,
                },
            ]
        elif state["state"] in ("connecting", "reconnecting"):
            lanes = [
                {
                    "name": "default#1",
                    "state": "connecting",
                    "since": "2026-12-28T18:30:00.5Z",
                    "rttMs": 0.0,
                }
            ]
        status_obj = {
            "v": 1,
            "state": state["state"],
            "since": "2026-12-28T18:30:00.123456789Z",
            "reconnects": state["reconnects"],
            "server": state["server"],
            "target": state["target"],
            "name": state["name"],
            "domains": state["domains"],
            "certExpires": "2027-12-28T18:30:00Z" if has_identity else "0001-01-01T00:00:00Z",
            "lanes": lanes,
            "activeStreams": 0,
            "bytesIn": 0,
            "bytesOut": 0,
        }
        if state["error"]:
            status_obj["error"] = state["error"]
        out = {
            "status": status_obj,
            "autostart": bool(state["autostart"] and has_identity),
        }
        if include_identities and (identities or mode in ("keys-demo", "large-64-keys", "oversized-then-recover")):
            out["identities"] = identities
        return out

    # Emit URL first, then initial status (matches ref/menu-contract.md).
    if mode == "bad-json-then-ok":
        sys.stdout.write("{not valid json\n")
        sys.stdout.flush()

    emit({"url": f"http://127.0.0.1:{port}/"})

    if mode == "oversized-then-recover":
        # Emit an over-2-MiB status line first, then wait for any command to emit normal status.
        huge_pad = "x" * (2 * 1024 * 1024 + 4096)
        emit({"status": make_status()["status"], "autostart": False, "pad": huge_pad})
    else:
        emit(make_status())

    if mode == "crash-once":
        marker = opts["marker_file"] or (os.path.join(state_dir, ".crashed-once") if state_dir else "")
        if marker and not os.path.exists(marker):
            with open(marker, "w", encoding="utf-8") as f:
                f.write("1\n")
            time.sleep(0.05)
            record(rec, {"event": "crash-once"})
            sys.stderr.write("simulated first crash\n")
            sys.exit(1)

    next_id = 100
    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except Exception as exc:
            emit({"error": f"Bad JSON command: {exc}"})
            continue

        record(rec, {"event": "cmd", "msg": msg})
        cmd = msg.get("cmd")

        if cmd == "start":
            if not has_identity:
                emit({"error": "Import an identity file first."})
                continue
            if state["state"] in ("connecting", "connected", "reconnecting"):
                continue
            state["state"] = "connecting"
            state["error"] = ""
            emit(make_status())
            state["state"] = "connected"
            emit(make_status())

        elif cmd == "stop":
            state["state"] = "stopped"
            state["error"] = ""
            emit(make_status())

        elif cmd == "autostart":
            value = bool(msg.get("value"))
            if value and not has_identity:
                emit({"error": "Import an identity file before you switch this on."})
                continue
            state["autostart"] = value
            if settings_path:
                stored_settings["autostart"] = value
                with open(settings_path, "w", encoding="utf-8") as f:
                    json.dump(stored_settings, f)
            emit(make_status())

        elif cmd == "add-identity":
            path = str(msg.get("path") or "").strip()
            if not path or "bad-perms" in path:
                emit({"error": f"{path or 'path'} is readable by group or others (mode 0644). Restrict it with: chmod 600 {path or 'FILE'}"})
                continue
            next_id += 1
            name = os.path.splitext(os.path.basename(path))[0] or f"key-{next_id}"
            make_active = len(identities) == 0
            identities.append(
                {
                    "id": f"added-{next_id}",
                    "path": path,
                    "managed": False,
                    "active": make_active,
                    "state": "ok",
                    "error": "",
                    "name": name,
                    "server": "t.example.com:9443",
                    "target": "",
                    "domains": [f"{name}.example.com"],
                    "expires": "2027-12-28T00:00:00Z",
                    "serial": f"{next_id:032x}",
                    "keys": [],
                    "serverState": "unchecked",
                }
            )
            if make_active:
                has_identity = True
                state["name"] = name
            emit(make_status())

        elif cmd == "use-identity":
            target_id = str(msg.get("id") or "").strip()
            new_target = str(msg.get("target") or "").strip()
            match = next((e for e in identities if e["id"] == target_id), None)
            if not match:
                emit({"error": "That client key is not registered."})
                continue
            if match["state"] != "ok":
                emit({"error": f"Cannot switch to this key: {match['error'] or match['state']}"})
                continue
            effective_target = new_target or match.get("target", "")
            if state["state"] in ("connected", "connecting", "reconnecting") and not effective_target:
                emit({"error": f"Set the local target for {match['name']} first: open settings and choose Use there."})
                continue
            for e in identities:
                e["active"] = (e["id"] == target_id)
            match["target"] = effective_target
            state["name"] = match["name"]
            state["target"] = effective_target
            state["domains"] = match["domains"]
            emit(make_status())

        elif cmd == "remove-identity":
            target_id = str(msg.get("id") or "").strip()
            match = next((e for e in identities if e["id"] == target_id), None)
            if not match:
                emit({"error": "That client key is not registered."})
                continue
            if match["active"] and state["state"] in ("connected", "connecting", "reconnecting"):
                emit({"error": "Stop the tunnel before removing the active key."})
                continue
            identities[:] = [e for e in identities if e["id"] != target_id]
            if match["active"]:
                state["name"] = ""
                has_identity = False
            emit(make_status())

        elif cmd == "import-legacy":
            if settings_path and os.path.exists(settings_path):
                # Silently ignore if settings.json already exists.
                record(rec, {"event": "import-legacy-ignored"})
                continue
            incoming = msg.get("settings") or {}
            if isinstance(incoming, dict):
                if incoming.get("server") and incoming.get("server") != "localhost:9443":
                    state["server"] = incoming["server"]
                if incoming.get("target"):
                    state["target"] = incoming["target"]
                if isinstance(incoming.get("domains"), list):
                    state["domains"] = incoming["domains"]
                if "autostart" in incoming:
                    state["autostart"] = bool(incoming["autostart"])
                if settings_path:
                    with open(settings_path, "w", encoding="utf-8") as f:
                        json.dump(incoming, f)
            record(rec, {"event": "import-legacy-applied", "settings": incoming})
            emit(make_status())

        else:
            emit({"error": f"Unknown command: {cmd}"})

    # Stdin EOF
    record(rec, {"event": "stdin-eof"})
    if mode == "hang-on-eof":
        while True:
            time.sleep(1)

    if httpd:
        httpd.shutdown()
    sys.exit(0)


if __name__ == "__main__":
    main()
