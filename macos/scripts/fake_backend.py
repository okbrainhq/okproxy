#!/usr/bin/env python3
"""Fake `okproxy app --menu` child for development and automated tests.

Implements the wire contract documented in spec/architecture-v2.md and
ref/menu-contract.md until internal/app arrives in the second Go bundle.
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

    has_identity = mode != "no-identity"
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

    state = {
        "state": initial_state,
        "error": initial_error,
        "reconnects": 0,
        "server": server_addr,
        "target": target_addr,
        "name": "macbook" if has_identity else "",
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
        return {
            "status": status_obj,
            "autostart": bool(state["autostart"] and has_identity),
        }

    # Emit URL first, then initial status (matches ref/menu-contract.md).
    if mode == "bad-json-then-ok":
        sys.stdout.write("{not valid json\n")
        sys.stdout.flush()

    emit({"url": f"http://127.0.0.1:{port}/"})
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
