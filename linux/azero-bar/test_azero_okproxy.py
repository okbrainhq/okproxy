#!/usr/bin/env python3
"""Automated unit & protocol tests for linux/azero-bar/azero-okproxy."""
from datetime import datetime, timezone
import importlib.machinery
import importlib.util
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

import gi

gi.require_version("GLib", "2.0")
from gi.repository import GLib  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "azero-okproxy")


def load_module():
    loader = importlib.machinery.SourceFileLoader("azero_okproxy", SCRIPT)
    spec = importlib.util.spec_from_loader("azero_okproxy", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


MOD = load_module()


class FakeMenuServer:
    """Small Unix stream socket server implementing spec/client-keys-v1.md."""

    def __init__(self, path, url="http://127.0.0.1:4781/"):
        self.path = path
        self.url = url
        self.lock = threading.Lock()
        self.clients = []
        self.received_cmds = []
        self.stop_event = threading.Event()
        self.autostart = False
        self.status = {
            "v": 1,
            "state": "stopped",
            "since": "2026-12-29T00:00:00Z",
            "reconnects": 0,
            "server": "t.example.com:9443",
            "target": "localhost:3000",
            "name": "app1",
            "domains": ["app1.example.com"],
            "certExpires": "2027-12-28T00:00:00Z",
            "lanes": [],
            "activeStreams": 0,
            "bytesIn": 0,
            "bytesOut": 0,
        }
        self.identities = [
            {
                "id": "id-1",
                "path": "/home/me/app1.okproxy",
                "managed": False,
                "active": True,
                "state": "ok",
                "error": "",
                "name": "app1",
                "server": "t.example.com:9443",
                "target": "localhost:3000",
                "domains": ["app1.example.com"],
                "expires": "2027-12-28T00:00:00Z",
                "serial": "0123456789abcdef0123456789abcdef",
                "keys": [],
                "serverState": "unchecked",
            }
        ]
        self.srv = None
        self.thread = None

    def start(self):
        os.makedirs(os.path.dirname(self.path), mode=0o700, exist_ok=True)
        if os.path.exists(self.path):
            os.unlink(self.path)
        self.stop_event.clear()
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(self.path)
        os.chmod(self.path, 0o600)
        self.srv.listen(8)
        self.srv.settimeout(0.1)
        self.thread = threading.Thread(target=self._accept_loop, daemon=True)
        self.thread.start()

    def stop(self):
        self.stop_event.set()
        if self.srv:
            try:
                self.srv.close()
            except OSError:
                pass
            self.srv = None
        with self.lock:
            for c in list(self.clients):
                try:
                    c.close()
                except OSError:
                    pass
            self.clients.clear()
        if self.thread:
            self.thread.join(timeout=2.0)
            self.thread = None
        if os.path.exists(self.path):
            try:
                os.unlink(self.path)
            except OSError:
                pass

    def _state_line(self):
        return (
            json.dumps(
                {
                    "status": self.status,
                    "autostart": self.autostart,
                    "identities": self.identities,
                },
                separators=(",", ":"),
            )
            + "\n"
        ).encode("utf-8")

    def broadcast_state(self):
        data = self._state_line()
        with self.lock:
            dead = []
            for c in self.clients:
                try:
                    c.sendall(data)
                except OSError:
                    dead.append(c)
            for c in dead:
                self.clients.remove(c)

    def _accept_loop(self):
        while not self.stop_event.is_set():
            try:
                conn, _ = self.srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with self.lock:
                self.clients.append(conn)
            threading.Thread(target=self._client_loop, args=(conn,), daemon=True).start()

    def _send(self, conn, obj):
        conn.sendall((json.dumps(obj, separators=(",", ":")) + "\n").encode("utf-8"))

    def _client_loop(self, conn):
        try:
            self._send(conn, {"url": self.url})
            conn.sendall(self._state_line())
            buf = b""
            conn.settimeout(0.2)
            while not self.stop_event.is_set():
                try:
                    chunk = conn.recv(4096)
                except socket.timeout:
                    continue
                if not chunk:
                    break
                buf += chunk
                while b"\n" in buf:
                    raw, buf = buf.split(b"\n", 1)
                    if not raw.strip():
                        continue
                    self._handle_cmd(conn, raw.decode("utf-8", errors="replace"))
        except OSError:
            pass
        finally:
            with self.lock:
                if conn in self.clients:
                    self.clients.remove(conn)
            try:
                conn.close()
            except OSError:
                pass

    def _handle_cmd(self, conn, line):
        try:
            msg = json.loads(line)
        except ValueError:
            self._send(conn, {"error": "invalid JSON"})
            return
        cmd = msg.get("cmd")
        with self.lock:
            self.received_cmds.append(msg)
        if cmd == "start":
            self.status["state"] = "connected"
            self.status.pop("error", None)
            self.broadcast_state()
        elif cmd == "stop":
            self.status["state"] = "stopped"
            self.broadcast_state()
        elif cmd == "autostart":
            self.autostart = bool(msg.get("value"))
            self.broadcast_state()
        elif cmd == "add-identity":
            path = msg.get("path", "")
            if path.endswith(".bad"):
                self._send(conn, {"error": "chmod 600 " + path})
                return
            new_id = "id-%d" % (len(self.identities) + 1)
            self.identities.append(
                {
                    "id": new_id,
                    "path": path,
                    "managed": False,
                    "active": False,
                    "state": "ok",
                    "error": "",
                    "name": os.path.splitext(os.path.basename(path))[0],
                    "server": "t2.example.com:9443",
                    "target": "",
                    "domains": ["app2.example.com"],
                    "expires": "2028-01-01T00:00:00Z",
                    "serial": "fedcba9876543210fedcba9876543210",
                    "keys": [],
                    "serverState": "unchecked",
                }
            )
            self.broadcast_state()
        elif cmd == "use-identity":
            target_id = msg.get("id")
            new_target = (msg.get("target") or "").strip()
            found = None
            for e in self.identities:
                if e["id"] == target_id:
                    found = e
                    break
            if not found:
                self._send(conn, {"error": "unknown key id"})
                return
            eff_target = new_target or (found.get("target") or "").strip()
            if self.status.get("state") in ("connected", "connecting", "reconnecting") and not eff_target:
                self._send(
                    conn,
                    {
                        "error": "Set the local target for %s first: open settings and choose Use there."
                        % (found.get("name") or target_id)
                    },
                )
                return
            if new_target:
                found["target"] = new_target
            for e in self.identities:
                e["active"] = e["id"] == target_id
            self.status["name"] = found["name"]
            self.status["server"] = found["server"]
            self.status["target"] = eff_target
            self.status["domains"] = found["domains"]
            self.broadcast_state()
        else:
            self._send(conn, {"error": "unknown command"})


class BarFormattingTests(unittest.TestCase):
    def test_all_bar_states(self):
        # 1. Offline (app not running)
        icon, tip, cls = MOD.bar_state(False, None, [], socket_path="/run/user/1000/okproxy-go/menu.sock")
        self.assertEqual(icon, MOD.ICON_OFFLINE)
        self.assertEqual(cls, "offline")
        self.assertIn("App not running", tip)

        # 2. Connected
        st = {
            "state": "connected",
            "name": "prod-app",
            "server": "t.example.com:9443",
            "domains": ["a.example.com", "b.example.com"],
            "target": "127.0.0.1:8080",
        }
        icon, tip, cls = MOD.bar_state(True, st, [{"id": "1"}])
        self.assertEqual(icon, MOD.ICON_CONNECTED)
        self.assertEqual(cls, "connected")
        self.assertIn("Connected (prod-app)", tip)
        self.assertIn("Server: t.example.com:9443", tip)
        self.assertIn("Domains: a.example.com, b.example.com", tip)
        self.assertIn("Target: 127.0.0.1:8080", tip)

        # 3. Connecting
        st = {"state": "connecting", "name": "prod-app", "server": "t.example.com:9443"}
        icon, tip, cls = MOD.bar_state(True, st, [{"id": "1"}])
        self.assertEqual(icon, MOD.ICON_CONNECTING)
        self.assertEqual(cls, "connecting")
        self.assertIn("Connecting (prod-app)", tip)

        # 4. Reconnecting
        st = {
            "state": "reconnecting",
            "name": "prod-app",
            "reconnects": 4,
            "error": "network unreachable",
        }
        icon, tip, cls = MOD.bar_state(True, st, [{"id": "1"}])
        self.assertEqual(icon, MOD.ICON_CONNECTING)
        self.assertEqual(cls, "reconnecting")
        self.assertIn("Reconnecting (attempt 4)", tip)
        self.assertIn("Error: network unreachable", tip)

        # 5. Stopped (with and without key)
        st = {"state": "stopped", "name": "", "target": ""}
        icon, tip, cls = MOD.bar_state(True, st, [])
        self.assertEqual(icon, MOD.ICON_STOPPED)
        self.assertEqual(cls, "stopped")
        self.assertIn("Stopped", tip)
        self.assertIn("No key file registered", tip)

        # 6. Failed
        st = {"state": "failed", "name": "prod-app", "error": "certificate revoked"}
        icon, tip, cls = MOD.bar_state(True, st, [{"id": "1"}])
        self.assertEqual(icon, MOD.ICON_FAILED)
        self.assertEqual(cls, "failed")
        self.assertIn("Failed (prod-app)", tip)
        self.assertIn("Error: certificate revoked", tip)

    def test_pango_escaping(self):
        st = {
            "state": "failed",
            "name": "<script>&\"'test",
            "error": "bad <tag> & 'quote' \"double\"",
            "server": "host&port:9443",
        }
        icon, tip, cls = MOD.bar_state(True, st, [{"id": "1"}])
        raw = MOD.format_bar_json(icon, tip, cls)
        parsed = json.loads(raw)
        self.assertEqual(parsed["class"], "failed")
        self.assertEqual(parsed["text"], MOD.ICON_FAILED)
        self.assertNotIn("<script>", parsed["tooltip"])
        self.assertIn("&lt;script&gt;&amp;&quot;&apos;test", parsed["tooltip"])
        self.assertIn("bad &lt;tag&gt; &amp; &apos;quote&apos; &quot;double&quot;", parsed["tooltip"])

    def test_dev_defaults(self):
        self.assertTrue(MOD.default_socket_path(dev=False, runtime_dir="/tmp/rt").endswith("/okproxy-go/menu.sock"))
        self.assertTrue(MOD.default_socket_path(dev=True, runtime_dir="/tmp/rt").endswith("/okproxy-go-dev/menu.sock"))
        _i, tip, _c = MOD.bar_state(False, None, [], dev=True)
        self.assertIn("OkProxy (dev)", tip)

    def test_rfc3339_and_expiry(self):
        now = datetime(2026, 12, 29, 0, 0, 0, tzinfo=timezone.utc)
        self.assertIsNone(MOD.parse_rfc3339("0001-01-01T00:00:00Z"))
        self.assertIsNotNone(MOD.parse_rfc3339("2027-01-05T12:34:56.123456789+05:30"))

        txt, warn = MOD.format_expiry("2026-12-01T00:00:00Z", now=now)
        self.assertTrue(warn)
        self.assertIn("Expired 2026-12-01", txt)

        txt, warn = MOD.format_expiry("2027-01-05T00:00:00Z", now=now)
        self.assertTrue(warn)
        self.assertIn("7d left", txt)

        txt, warn = MOD.format_expiry("2027-12-28T00:00:00Z", now=now)
        self.assertFalse(warn)
        self.assertEqual(txt, "Expires 2027-12-28")

    def test_parse_menu_line(self):
        self.assertEqual(MOD.parse_menu_line('{"url":"http://127.0.0.1:4781/"}'), ("url", "http://127.0.0.1:4781/"))
        kind, payload = MOD.parse_menu_line('{"status":{"state":"connected"},"autostart":true,"identities":[{"id":"a"}]}')
        self.assertEqual(kind, "state")
        self.assertTrue(payload["autostart"])
        self.assertEqual(len(payload["identities"]), 1)

        # Older server without identities field
        kind, payload = MOD.parse_menu_line('{"status":{"state":"stopped"},"autostart":false}')
        self.assertEqual(kind, "state")
        self.assertEqual(payload["identities"], [])

        self.assertEqual(MOD.parse_menu_line('{"error":"chmod 600 foo"}'), ("error", "chmod 600 foo"))
        self.assertEqual(MOD.parse_menu_line("not json")[0], "invalid")
        self.assertEqual(MOD.parse_menu_line("[1,2]")[0], "invalid")
        self.assertEqual(MOD.parse_menu_line('{"foo":1}')[0], "unknown")

    def test_key_target_formatting_and_settings_offer(self):
        self.assertEqual(MOD.format_key_target("127.0.0.1:3000"), ("Target: 127.0.0.1:3000", True))
        self.assertEqual(MOD.format_key_target("  localhost:8080  "), ("Target: localhost:8080", True))
        self.assertEqual(MOD.format_key_target(""), ("Target: not set", False))
        self.assertEqual(MOD.format_key_target(None), ("Target: not set", False))

        self.assertTrue(
            MOD.error_needs_settings("Set the local target for beta first: open settings and choose Use there.")
        )
        self.assertTrue(MOD.error_needs_settings("Set the local target first."))
        self.assertTrue(MOD.error_needs_settings("missing target", pending_use_no_target=True))
        self.assertFalse(MOD.error_needs_settings("chmod 600 /home/me/beta.okproxy"))
        self.assertFalse(MOD.error_needs_settings("Cannot switch to this key: File not found"))

    def test_n3_key_meta_clarifies_file_ok_unchecked(self):
        now = datetime(2026, 12, 29, 0, 0, 0, tzinfo=timezone.utc)
        entry_unchecked = {
            "state": "ok",
            "serverState": "unchecked",
            "expires": "2027-12-28T00:00:00Z",
        }
        text, is_err = MOD.format_key_meta(entry_unchecked, now=now)
        self.assertFalse(is_err)
        self.assertIn("File OK, not checked by the server yet", text)
        self.assertNotIn(" · ok", text)
        self.assertIn("Expires 2027-12-28", text)

        entry_accepted = {
            "state": "ok",
            "serverState": "accepted",
            "expires": "2027-12-28T00:00:00Z",
        }
        text, is_err = MOD.format_key_meta(entry_accepted, now=now)
        self.assertFalse(is_err)
        self.assertIn("File OK", text)
        self.assertIn("server accepted", text)

        entry_refused = {
            "state": "ok",
            "serverState": "refused",
            "expires": "2027-12-28T00:00:00Z",
        }
        text, is_err = MOD.format_key_meta(entry_refused, now=now)
        self.assertTrue(is_err)
        self.assertIn("server refused", text)

        entry_expired = {
            "state": "expired",
            "serverState": "unchecked",
            "expires": "2026-12-01T00:00:00Z",
        }
        text, is_err = MOD.format_key_meta(entry_expired, now=now)
        self.assertTrue(is_err)
        self.assertIn("State: expired", text)

    def test_m9_bar_state_protocol_error_not_offline(self):
        icon, tip, cls = MOD.bar_state(
            True,
            None,
            [],
            protocol_error="Status update from OkProxy exceeds the menu limit; open settings.",
        )
        self.assertEqual(icon, MOD.ICON_FAILED)
        self.assertEqual(cls, "failed")
        self.assertNotIn("App not running", tip)
        self.assertIn("exceeds the menu limit", tip)


class ProtocolAndReconnectTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="azero-okproxy-test-")
        self.sock_path = os.path.join(self.tmp, "okproxy-go", "menu.sock")
        self.server = FakeMenuServer(self.sock_path)

    def tearDown(self):
        self.server.stop()
        for root, dirs, files in os.walk(self.tmp, topdown=False):
            for f in files:
                os.unlink(os.path.join(root, f))
            for d in dirs:
                os.rmdir(os.path.join(root, d))
        os.rmdir(self.tmp)

    def test_client_protocol_commands_and_errors(self):
        self.server.start()
        events = []
        loop = GLib.MainLoop()

        def on_url(u):
            events.append(("url", u))

        def on_state(st, auto, ids):
            events.append(("state", st["state"], auto, len(ids), st.get("name")))

        def on_error(err):
            events.append(("error", err))

        client = MOD.MenuSocketClient(
            self.sock_path,
            on_url=on_url,
            on_state=on_state,
            on_error=on_error,
        )
        client.start()

        def step1():
            ok, err = client.send_cmd({"cmd": "start"})
            self.assertTrue(ok, err)
            return False

        def step2():
            ok, err = client.send_cmd({"cmd": "autostart", "value": True})
            self.assertTrue(ok, err)
            ok, err = client.send_cmd({"cmd": "add-identity", "path": "/tmp/app2.okproxy"})
            self.assertTrue(ok, err)
            ok, err = client.send_cmd({"cmd": "add-identity", "path": "/tmp/world.bad"})
            self.assertTrue(ok, err)
            return False

        def step3():
            # While connected, switching to a key without a target is refused without stopping.
            ok, err = client.send_cmd({"cmd": "use-identity", "id": "id-2"})
            self.assertTrue(ok, err)
            return False

        def step4():
            # Passing target in use-identity succeeds and updates the key's target.
            ok, err = client.send_cmd({"cmd": "use-identity", "id": "id-2", "target": "127.0.0.1:4000"})
            self.assertTrue(ok, err)
            return False

        def finish():
            loop.quit()
            return False

        GLib.timeout_add(120, step1)
        GLib.timeout_add(240, step2)
        GLib.timeout_add(360, step3)
        GLib.timeout_add(480, step4)
        GLib.timeout_add(640, finish)
        loop.run()
        client.close()

        self.assertIn(("url", "http://127.0.0.1:4781/"), events)
        self.assertIn(("state", "stopped", False, 1, "app1"), events)
        self.assertIn(("state", "connected", False, 1, "app1"), events)
        self.assertIn(("state", "connected", True, 2, "app1"), events)
        self.assertIn(
            ("error", "Set the local target for app2 first: open settings and choose Use there."),
            events,
        )
        self.assertIn(("state", "connected", True, 2, "app2"), events)
        self.assertIn(("error", "chmod 600 /tmp/world.bad"), events)
        self.assertEqual(client.status.get("target"), "127.0.0.1:4000")
        id2 = next(k for k in client.identities if k["id"] == "id-2")
        self.assertEqual(id2.get("target"), "127.0.0.1:4000")

    def test_bar_subprocess_states_and_reconnect(self):
        # Start --bar before server exists -> should report offline first.
        proc = subprocess.Popen(
            [sys.executable, SCRIPT, "--bar", "--socket", self.sock_path],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        try:
            def read_json(timeout=4.0):
                deadline = time.time() + timeout
                import select
                while time.time() < deadline:
                    r, _, _ = select.select([proc.stdout], [], [], 0.1)
                    if r:
                        line = proc.stdout.readline()
                        if not line:
                            raise AssertionError("bar process exited unexpectedly")
                        return json.loads(line)
                raise AssertionError("timed out waiting for bar JSON line")

            first = read_json()
            self.assertEqual(first["class"], "offline")
            self.assertEqual(first["text"], MOD.ICON_OFFLINE)

            # Start server -> bar reconnects automatically and reports stopped.
            self.server.start()
            second = read_json(timeout=4.0)
            self.assertEqual(second["class"], "stopped")
            self.assertEqual(second["text"], MOD.ICON_STOPPED)

            # Transition to connected -> bar emits connected.
            self.server.status["state"] = "connected"
            self.server.broadcast_state()
            third = read_json()
            self.assertEqual(third["class"], "connected")
            self.assertEqual(third["text"], MOD.ICON_CONNECTED)

            # Stop server -> bar emits offline.
            self.server.stop()
            fourth = read_json()
            self.assertEqual(fourth["class"], "offline")

            # Restart server -> bar reconnects automatically again!
            self.server.status["state"] = "failed"
            self.server.status["error"] = "bad <key> & cert"
            self.server.start()
            fifth = read_json(timeout=4.0)
            self.assertEqual(fifth["class"], "failed")
            self.assertEqual(fifth["text"], MOD.ICON_FAILED)
            self.assertIn("bad &lt;key&gt; &amp; cert", fifth["tooltip"])
        finally:
            proc.terminate()
            proc.wait(timeout=3)
            proc.stdout.close()
            proc.stderr.close()

    def test_m9_large_registry_over_64kib_and_oversized_error(self):
        # Build a registry of 200 keys (> 64 KiB JSON line)
        many_keys = []
        for i in range(200):
            many_keys.append(
                {
                    "id": f"key-{i:04d}",
                    "path": f"/home/azero/.okproxy-keys/client-service-{i:04d}.okproxy",
                    "managed": False,
                    "active": i == 0,
                    "state": "ok",
                    "error": "",
                    "name": f"client-service-{i:04d}",
                    "server": "tunnel.example.com:9443",
                    "target": f"127.0.0.1:{8000 + i}",
                    "domains": [f"svc-{i:04d}.example.com", f"api-{i:04d}.example.com"],
                    "expires": "2027-12-28T00:00:00Z",
                    "serial": f"{i:032x}",
                    "keys": [],
                    "serverState": "unchecked",
                }
            )
        self.server.identities = many_keys
        self.server.status["state"] = "connected"
        line_len = len(self.server._state_line())
        self.assertGreater(line_len, 64 * 1024, f"expected >64 KiB status line, got {line_len}")
        self.server.start()

        # 1. MenuSocketClient must accept >64 KiB status lines without dropping or disconnecting
        states = []
        proto_errors = []
        disconnects = []
        loop = GLib.MainLoop()

        client = MOD.MenuSocketClient(
            self.sock_path,
            on_state=lambda st, auto, ids: (states.append((st["state"], len(ids))), loop.quit()),
            on_protocol_error=lambda msg: proto_errors.append(msg),
            on_disconnect=lambda: disconnects.append(True),
        )
        client.start()
        GLib.timeout_add(2000, lambda: (loop.quit(), False)[1])
        loop.run()
        self.assertEqual(states, [("connected", 200)])
        self.assertEqual(proto_errors, [])
        self.assertEqual(disconnects, [])
        self.assertTrue(client.connected)

        # 2. A line exceeding MAX_STATUS_LINE_BYTES must surface a clear size error
        # instead of disconnecting / showing "App not running", and recover when a smaller line arrives.
        orig_max = MOD.MAX_STATUS_LINE_BYTES
        try:
            MOD.MAX_STATUS_LINE_BYTES = 16 * 1024
            loop2 = GLib.MainLoop()
            client.on_state = lambda st, auto, ids: states.append((st["state"], len(ids)))
            client.on_protocol_error = lambda msg: (proto_errors.append(msg), loop2.quit())

            # Trigger broadcast of the >64 KiB status line from a thread (as the real Go server does)
            self.server.status["name"] = "trigger-oversize"
            t2 = threading.Thread(target=self.server.broadcast_state, daemon=True)
            t2.start()
            GLib.timeout_add(2000, lambda: (loop2.quit(), False)[1])
            loop2.run()
            t2.join(timeout=2.0)

            self.assertTrue(proto_errors, "expected on_protocol_error for oversized status line")
            self.assertIn("too large", proto_errors[-1].lower())
            self.assertEqual(disconnects, [], "oversized status line should not drop connection")
            self.assertTrue(client.connected)
            self.assertEqual(client.url, "http://127.0.0.1:4781/")

            # Subsequent smaller status line must recover cleanly and clear protocol_error
            loop3 = GLib.MainLoop()
            client.on_state = lambda st, auto, ids: (states.append((st["state"], len(ids))), loop3.quit())
            self.server.identities = many_keys[:1]
            self.server.status["name"] = "recovered"
            t3 = threading.Thread(target=self.server.broadcast_state, daemon=True)
            t3.start()
            GLib.timeout_add(2000, lambda: (loop3.quit(), False)[1])
            loop3.run()
            t3.join(timeout=2.0)

            self.assertEqual(states[-1], ("connected", 1))
            self.assertEqual(client.protocol_error, "")
        finally:
            MOD.MAX_STATUS_LINE_BYTES = orig_max
            client.close()

    def test_m9_bar_subprocess_large_and_oversized_status(self):
        # 200 keys -> ~80 KiB status line (>64 KiB, well within 2 MiB limit)
        many_keys = [
            {
                "id": f"key-{i:04d}",
                "path": f"/home/azero/.okproxy-keys/client-service-{i:04d}.okproxy",
                "managed": False,
                "active": i == 0,
                "state": "ok",
                "error": "",
                "name": f"client-service-{i:04d}",
                "server": "tunnel.example.com:9443",
                "target": f"127.0.0.1:{8000 + i}",
                "domains": [f"svc-{i:04d}.example.com", f"api-{i:04d}.example.com"],
                "expires": "2027-12-28T00:00:00Z",
                "serial": f"{i:032x}",
                "keys": [],
                "serverState": "unchecked",
            }
            for i in range(200)
        ]
        self.server.identities = many_keys
        self.server.status["state"] = "connected"
        self.server.start()

        proc = subprocess.Popen(
            [sys.executable, SCRIPT, "--bar", "--socket", self.sock_path],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        try:
            def read_json(timeout=4.0):
                deadline = time.time() + timeout
                import select
                while time.time() < deadline:
                    r, _, _ = select.select([proc.stdout], [], [], 0.1)
                    if r:
                        line = proc.stdout.readline()
                        if not line:
                            raise AssertionError("bar process exited unexpectedly")
                        return json.loads(line)
                raise AssertionError("timed out waiting for bar JSON line")

            first = read_json()
            self.assertEqual(first["class"], "connected")
            self.assertEqual(first["text"], MOD.ICON_CONNECTED)

            # Send a line exceeding the real 2 MiB MAX_STATUS_LINE_BYTES limit
            oversized = (
                b'{"status":{"state":"connected","name":"huge","padding":"'
                + (b"x" * (MOD.MAX_STATUS_LINE_BYTES + 4096))
                + b'"},"autostart":false,"identities":[]}\n'
            )

            def send_raw(data):
                with self.server.lock:
                    for c in list(self.server.clients):
                        c.settimeout(5.0)
                        c.sendall(data)
                        c.settimeout(0.2)

            t = threading.Thread(target=send_raw, args=(oversized,), daemon=True)
            t.start()
            second = read_json(timeout=5.0)
            t.join(timeout=5.0)
            self.assertEqual(second["class"], "failed")
            self.assertEqual(second["text"], MOD.ICON_FAILED)
            self.assertNotIn("App not running", second["tooltip"])
            self.assertIn("too large", second["tooltip"].lower())
            self.assertIn("2 MiB", second["tooltip"])

            # Recover cleanly when a normal-sized status update arrives
            self.server.identities = many_keys[:1]
            self.server.status["state"] = "stopped"
            t2 = threading.Thread(target=self.server.broadcast_state, daemon=True)
            t2.start()
            third = read_json(timeout=4.0)
            t2.join(timeout=4.0)
            self.assertEqual(third["class"], "stopped")
            self.assertEqual(third["text"], MOD.ICON_STOPPED)
        finally:
            proc.terminate()
            proc.wait(timeout=3)
            proc.stdout.close()
            proc.stderr.close()


if __name__ == "__main__":
    unittest.main()
