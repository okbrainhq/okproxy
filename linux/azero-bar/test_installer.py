#!/usr/bin/env python3
"""Automated tests for scripts/deploy/azero-bar.sh in an isolated temp HOME."""
import os
import shutil
import stat
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
INSTALLER = os.path.join(REPO_ROOT, "scripts", "deploy", "azero-bar.sh")

SAMPLE_WAYBAR_CONFIG = """{
  // azero top bar comment with "quotes" and // slashes
  "layer": "top",
  "position": "top",
  "height": 30,
  "spacing": 0,
  "modules-left": ["custom/apps", "sway/workspaces"],
  "modules-center": [],
  "modules-right": ["custom/split", "custom/close", "custom/net", "wireplumber", "backlight", "battery", "tray", "clock", "custom/power"],
  "custom/apps": { "format": "Apps" },
  "custom/net": { "exec": "azero-net --bar", "return-type": "json", "restart-interval": 5, "on-click": "azero-open net" },
  "clock": { "format": "{:%d %b %H:%M}" }
}
"""

SAMPLE_WAYBAR_CSS = """/* azero bar style */
#custom-net, #wireplumber, #backlight, #battery {
  font-family: "Symbols Nerd Font";
  font-size: 18px;
}
#custom-net { margin-left: 8px; }
"""


class InstallerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="azero-bar-inst-")
        self.home = os.path.join(self.tmp, "home")
        self.runtime = os.path.join(self.tmp, "runtime")
        self.fake_tools = os.path.join(self.tmp, "tools")
        self.systemctl_log = os.path.join(self.tmp, "systemctl.log")
        os.makedirs(os.path.join(self.home, ".config", "waybar"), exist_ok=True)
        os.makedirs(self.runtime, mode=0o700, exist_ok=True)
        os.makedirs(self.fake_tools, exist_ok=True)

        # Fake okproxy binary
        self.fake_bin = os.path.join(self.tmp, "okproxy-fake")
        with open(self.fake_bin, "w", encoding="utf-8") as fh:
            fh.write("#!/bin/sh\necho fake-okproxy\n")
        os.chmod(self.fake_bin, 0o755)

        # Fake systemctl in PATH so we never touch the host's real systemd.
        # Touching self.systemctl_fail makes systemctl fail with exit 1.
        self.systemctl_fail = os.path.join(self.tmp, "systemctl.fail")
        fake_systemctl = os.path.join(self.fake_tools, "systemctl")
        with open(fake_systemctl, "w", encoding="utf-8") as fh:
            fh.write(
                "#!/bin/sh\n"
                f'echo "$*" >> "{self.systemctl_log}"\n'
                f'if [ -f "{self.systemctl_fail}" ]; then\n'
                '  echo "Failed to connect to user scope bus" >&2\n'
                "  exit 1\n"
                "fi\n"
                'if [ "$1" = "--user" ] && [ "$2" = "is-active" ]; then echo active; fi\n'
                "exit 0\n"
            )
        os.chmod(fake_systemctl, 0o755)

        # Use the real host waybar config if readable (to test exact real Azero comments),
        # otherwise fall back to SAMPLE_WAYBAR_CONFIG.
        real_cfg = os.path.expanduser("~/.config/waybar/config")
        real_css = os.path.expanduser("~/.config/waybar/style.css")
        self.cfg_path = os.path.join(self.home, ".config", "waybar", "config")
        self.css_path = os.path.join(self.home, ".config", "waybar", "style.css")
        if os.path.isfile(real_cfg) and os.path.isfile(real_css):
            shutil.copyfile(real_cfg, self.cfg_path)
            shutil.copyfile(real_css, self.css_path)
        else:
            with open(self.cfg_path, "w", encoding="utf-8") as fh:
                fh.write(SAMPLE_WAYBAR_CONFIG)
            with open(self.css_path, "w", encoding="utf-8") as fh:
                fh.write(SAMPLE_WAYBAR_CSS)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_inst(self, *args, check=True):
        env = {
            "HOME": self.home,
            "XDG_CONFIG_HOME": os.path.join(self.home, ".config"),
            "XDG_DATA_HOME": os.path.join(self.home, ".local", "share"),
            "XDG_RUNTIME_DIR": self.runtime,
            "PATH": self.fake_tools + ":" + os.environ.get("PATH", "/usr/bin:/bin"),
        }
        return subprocess.run(
            [INSTALLER, *args],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=check,
        )

    def read_bytes(self, path):
        with open(path, "rb") as fh:
            return fh.read()

    def test_dry_run_makes_no_changes(self):
        orig_cfg = self.read_bytes(self.cfg_path)
        orig_css = self.read_bytes(self.css_path)

        res = self.run_inst("install", "--dry-run", "--binary", self.fake_bin)
        self.assertIn("[dry-run]", res.stdout)
        self.assertEqual(self.read_bytes(self.cfg_path), orig_cfg)
        self.assertEqual(self.read_bytes(self.css_path), orig_css)
        self.assertFalse(os.path.exists(os.path.join(self.home, ".local", "bin", "azero-okproxy")))
        self.assertFalse(os.path.exists(self.systemctl_log))

    def test_install_twice_and_uninstall_restores_byte_for_byte(self):
        orig_cfg = self.read_bytes(self.cfg_path)
        orig_css = self.read_bytes(self.css_path)

        # First install
        self.run_inst("install", "--binary", self.fake_bin)
        after_first_cfg = self.read_bytes(self.cfg_path)
        after_first_css = self.read_bytes(self.css_path)
        self.assertNotEqual(after_first_cfg, orig_cfg)
        self.assertNotEqual(after_first_css, orig_css)
        self.assertIn(b'"custom/okproxy"', after_first_cfg)
        self.assertIn(b"#custom-okproxy", after_first_css)
        self.assertTrue(os.path.isfile(os.path.join(self.home, ".local", "bin", "okproxy")))
        self.assertTrue(os.path.isfile(os.path.join(self.home, ".local", "bin", "azero-okproxy")))
        self.assertTrue(os.path.isfile(os.path.join(self.home, ".config", "systemd", "user", "okproxy-app.service")))
        # Sway config must NOT be created or touched
        self.assertFalse(os.path.exists(os.path.join(self.home, ".config", "sway")))

        # Second install (idempotent)
        self.run_inst("install", "--binary", self.fake_bin)
        self.assertEqual(self.read_bytes(self.cfg_path), after_first_cfg)
        self.assertEqual(self.read_bytes(self.css_path), after_first_css)
        # Backup must still be the original bytes
        backup_cfg = os.path.join(self.home, ".local", "share", "azero-okproxy", "prod", "waybar-config.orig")
        self.assertEqual(self.read_bytes(backup_cfg), orig_cfg)

        # Status check
        st = self.run_inst("status")
        self.assertIn("waybar config: installed", st.stdout)
        self.assertIn("waybar style:  installed", st.stdout)

        # Dry-run uninstall changes nothing
        self.run_inst("uninstall", "--dry-run")
        self.assertEqual(self.read_bytes(self.cfg_path), after_first_cfg)

        # Real uninstall restores byte-for-byte
        self.run_inst("uninstall")
        self.assertEqual(self.read_bytes(self.cfg_path), orig_cfg)
        self.assertEqual(self.read_bytes(self.css_path), orig_css)
        self.assertFalse(os.path.exists(os.path.join(self.home, ".local", "bin", "okproxy")))
        self.assertFalse(os.path.exists(os.path.join(self.home, ".local", "bin", "azero-okproxy")))
        self.assertFalse(os.path.exists(os.path.join(self.home, ".config", "systemd", "user", "okproxy-app.service")))
        self.assertFalse(os.path.exists(os.path.join(self.home, ".local", "share", "azero-okproxy")))

    def test_prod_and_dev_side_by_side_restore_byte_for_byte(self):
        orig_cfg = self.read_bytes(self.cfg_path)
        orig_css = self.read_bytes(self.css_path)

        self.run_inst("install", "--binary", self.fake_bin)
        self.run_inst("install", "--dev", "--binary", self.fake_bin)

        both_cfg = self.read_bytes(self.cfg_path)
        self.assertIn(b'"custom/okproxy"', both_cfg)
        self.assertIn(b'"custom/okproxy-dev"', both_cfg)

        # Uninstall dev -> prod must remain intact including azero-okproxy
        self.run_inst("uninstall", "--dev")
        after_dev = self.read_bytes(self.cfg_path)
        self.assertIn(b'"custom/okproxy"', after_dev)
        self.assertNotIn(b'"custom/okproxy-dev"', after_dev)
        self.assertTrue(os.path.isfile(os.path.join(self.home, ".local", "bin", "azero-okproxy")))
        self.assertTrue(os.path.isfile(os.path.join(self.home, ".local", "bin", "okproxy")))
        self.assertFalse(os.path.exists(os.path.join(self.home, ".local", "bin", "okproxy-dev")))

        # Uninstall prod -> restored byte-for-byte
        self.run_inst("uninstall")
        self.assertEqual(self.read_bytes(self.cfg_path), orig_cfg)
        self.assertEqual(self.read_bytes(self.css_path), orig_css)
        self.assertFalse(os.path.exists(os.path.join(self.home, ".local", "bin", "azero-okproxy")))

    def test_refuses_unexpected_configs(self):
        cases = [
            ("missing_config", None, SAMPLE_WAYBAR_CSS, "not found"),
            ("invalid_jsonc", "{ broken json", SAMPLE_WAYBAR_CSS, "not valid JSONC"),
            ("no_modules_right", '{"layer": "top"}\n', SAMPLE_WAYBAR_CSS, "modules-right"),
            (
                "no_custom_net",
                '{"modules-right": ["clock"], "clock": {}}\n',
                SAMPLE_WAYBAR_CSS,
                "custom/net",
            ),
            (
                "unmanaged_okproxy_in_cfg",
                SAMPLE_WAYBAR_CONFIG.replace('"custom/net"', '"custom/net", "custom/okproxy"', 1),
                SAMPLE_WAYBAR_CSS,
                "without azero-bar.sh markers",
            ),
            (
                "unmanaged_okproxy_in_css",
                SAMPLE_WAYBAR_CONFIG,
                SAMPLE_WAYBAR_CSS + "\n#custom-okproxy { color: red; }\n",
                "without azero-bar.sh markers",
            ),
            (
                "mismatched_marker_cfg",
                SAMPLE_WAYBAR_CONFIG + "\n  // azero-okproxy:begin prod\n",
                SAMPLE_WAYBAR_CSS,
                "mismatched",
            ),
            (
                "multiline_modules_right",
                '{\n  "modules-right": [\n    "custom/net",\n    "clock"\n  ],\n  "custom/net": {},\n  "clock": {}\n}\n',
                SAMPLE_WAYBAR_CSS,
                "single-line",
            ),
        ]
        for label, cfg_content, css_content, expected_err in cases:
            with self.subTest(case=label):
                if cfg_content is None:
                    if os.path.exists(self.cfg_path):
                        os.unlink(self.cfg_path)
                else:
                    with open(self.cfg_path, "w", encoding="utf-8") as fh:
                        fh.write(cfg_content)
                with open(self.css_path, "w", encoding="utf-8") as fh:
                    fh.write(css_content)

                before_cfg = self.read_bytes(self.cfg_path) if os.path.exists(self.cfg_path) else None
                before_css = self.read_bytes(self.css_path)

                res = self.run_inst("install", "--binary", self.fake_bin, check=False)
                self.assertNotEqual(res.returncode, 0, f"{label} should have failed")
                self.assertIn(expected_err, res.stderr, f"{label}: stderr was {res.stderr!r}")

                after_cfg = self.read_bytes(self.cfg_path) if os.path.exists(self.cfg_path) else None
                self.assertEqual(after_cfg, before_cfg, f"{label} modified config on failure")
                self.assertEqual(self.read_bytes(self.css_path), before_css, f"{label} modified style on failure")
                self.assertFalse(os.path.exists(os.path.join(self.home, ".local", "bin", "okproxy")))

    def test_stale_backup_preserves_user_edits_after_reinstall(self):
        self.run_inst("install", "--binary", self.fake_bin)

        # User edits both waybar config and style.css after initial install
        cfg_text = self.read_bytes(self.cfg_path).decode("utf-8")
        css_text = self.read_bytes(self.css_path).decode("utf-8")
        user_cfg_marker = "  // user custom comment\n"
        user_css_rule = "/* user custom css */\n#clock { color: #eeeeee; }\n"
        edited_cfg = cfg_text.replace('"clock":', user_cfg_marker + '  "clock":', 1)
        edited_css = user_css_rule + css_text
        self.assertNotEqual(edited_cfg, cfg_text)
        with open(self.cfg_path, "w", encoding="utf-8") as fh:
            fh.write(edited_cfg)
        with open(self.css_path, "w", encoding="utf-8") as fh:
            fh.write(edited_css)

        # Re-install, then uninstall: user edits must survive!
        self.run_inst("install", "--binary", self.fake_bin)
        self.run_inst("uninstall")

        final_cfg = self.read_bytes(self.cfg_path).decode("utf-8")
        final_css = self.read_bytes(self.css_path).decode("utf-8")
        self.assertIn(user_cfg_marker, final_cfg)
        self.assertIn(user_css_rule, final_css)
        self.assertNotIn('"custom/okproxy"', final_cfg)
        self.assertNotIn("#custom-okproxy", final_css)

    def test_stale_backup_prod_dev_prod_uninstall_prod_keeps_dev(self):
        orig_cfg = self.read_bytes(self.cfg_path)
        orig_css = self.read_bytes(self.css_path)

        self.run_inst("install", "--binary", self.fake_bin)
        self.run_inst("install", "--dev", "--binary", self.fake_bin)
        # Re-install prod while dev is also installed
        self.run_inst("install", "--binary", self.fake_bin)

        # Uninstall prod: dev block in config & style must remain intact
        self.run_inst("uninstall")
        after_prod_uninst_cfg = self.read_bytes(self.cfg_path)
        after_prod_uninst_css = self.read_bytes(self.css_path)
        self.assertIn(b'"custom/okproxy-dev"', after_prod_uninst_cfg)
        self.assertIn(b"#custom-okproxy-dev", after_prod_uninst_css)
        self.assertNotIn(b'"custom/okproxy"', after_prod_uninst_cfg)
        self.assertNotIn(b"azero-okproxy:begin prod", after_prod_uninst_css)
        self.assertTrue(os.path.isfile(os.path.join(self.home, ".local", "bin", "okproxy-dev")))
        self.assertTrue(os.path.isfile(os.path.join(self.home, ".local", "bin", "azero-okproxy")))

        # Uninstall dev: restores original byte-for-byte
        self.run_inst("uninstall", "--dev")
        self.assertEqual(self.read_bytes(self.cfg_path), orig_cfg)
        self.assertEqual(self.read_bytes(self.css_path), orig_css)

    def test_style_css_without_final_newline_restores_byte_for_byte(self):
        orig_css = SAMPLE_WAYBAR_CSS.rstrip("\n").encode("utf-8")
        self.assertFalse(orig_css.endswith(b"\n"))
        with open(self.css_path, "wb") as fh:
            fh.write(orig_css)
        orig_cfg = self.read_bytes(self.cfg_path)

        # Install dev first, then prod (also verifies #custom-okproxy-dev does not block prod)
        self.run_inst("install", "--dev", "--binary", self.fake_bin)
        self.run_inst("install", "--binary", self.fake_bin)
        self.run_inst("uninstall", "--dev")
        self.run_inst("uninstall")

        self.assertEqual(self.read_bytes(self.cfg_path), orig_cfg)
        self.assertEqual(self.read_bytes(self.css_path), orig_css)

        # Also verify when user edits a line in a no-final-newline style.css
        self.run_inst("install", "--binary", self.fake_bin)
        cur_css = self.read_bytes(self.css_path).decode("utf-8")
        edited_css = cur_css.replace("margin-left: 8px;", "margin-left: 12px;")
        with open(self.css_path, "w", encoding="utf-8") as fh:
            fh.write(edited_css)
        self.run_inst("install", "--binary", self.fake_bin)
        self.run_inst("uninstall")
        self.assertEqual(
            self.read_bytes(self.css_path),
            orig_css.replace(b"margin-left: 8px;", b"margin-left: 12px;"),
        )

    def test_refuses_foreign_files_on_install_and_preserves_them_on_uninstall(self):
        targets = [
            ("okproxy_bin", os.path.join(self.home, ".local", "bin", "okproxy")),
            ("bar_bin", os.path.join(self.home, ".local", "bin", "azero-okproxy")),
            ("unit", os.path.join(self.home, ".config", "systemd", "user", "okproxy-app.service")),
        ]
        orig_cfg = self.read_bytes(self.cfg_path)
        orig_css = self.read_bytes(self.css_path)

        for label, target_path in targets:
            with self.subTest(foreign_install=label):
                os.makedirs(os.path.dirname(target_path), exist_ok=True)
                foreign_bytes = f"# foreign {label} owned by user\n".encode("utf-8")
                with open(target_path, "wb") as fh:
                    fh.write(foreign_bytes)
                os.chmod(target_path, 0o755)

                res = self.run_inst("install", "--binary", self.fake_bin, check=False)
                self.assertNotEqual(res.returncode, 0, f"install should refuse foreign {label}")
                self.assertEqual(self.read_bytes(target_path), foreign_bytes)
                self.assertEqual(self.read_bytes(self.cfg_path), orig_cfg)
                self.assertEqual(self.read_bytes(self.css_path), orig_css)

                # Uninstall must leave the foreign file untouched and report it
                ures = self.run_inst("uninstall")
                self.assertEqual(self.read_bytes(target_path), foreign_bytes)
                self.assertIn(target_path, ures.stdout)
                os.unlink(target_path)

    def test_modified_installed_files_not_overwritten_or_deleted(self):
        self.run_inst("install", "--binary", self.fake_bin)
        okproxy_path = os.path.join(self.home, ".local", "bin", "okproxy")
        bar_path = os.path.join(self.home, ".local", "bin", "azero-okproxy")
        unit_path = os.path.join(self.home, ".config", "systemd", "user", "okproxy-app.service")

        user_okproxy = b"#!/bin/sh\necho user-custom-okproxy\n"
        user_unit = b"[Unit]\nDescription=User Custom Unit\n"
        with open(okproxy_path, "wb") as fh:
            fh.write(user_okproxy)
        with open(unit_path, "wb") as fh:
            fh.write(user_unit)

        # Re-install must refuse to overwrite user-modified files
        res = self.run_inst("install", "--binary", self.fake_bin, check=False)
        self.assertNotEqual(res.returncode, 0)
        self.assertEqual(self.read_bytes(okproxy_path), user_okproxy)
        self.assertEqual(self.read_bytes(unit_path), user_unit)

        # Uninstall must remove unmodified bar_bin, leave modified okproxy & unit, and say so
        ures = self.run_inst("uninstall")
        self.assertFalse(os.path.exists(bar_path))
        self.assertEqual(self.read_bytes(okproxy_path), user_okproxy)
        self.assertEqual(self.read_bytes(unit_path), user_unit)
        self.assertIn(okproxy_path, ures.stdout)
        self.assertIn(unit_path, ures.stdout)

    def test_refuses_symlink_waybar_config_and_style(self):
        orig_cfg = self.read_bytes(self.cfg_path)
        orig_css = self.read_bytes(self.css_path)

        # 1. Symlinked waybar config
        real_cfg = os.path.join(self.tmp, "real-waybar-config")
        with open(real_cfg, "wb") as fh:
            fh.write(orig_cfg)
        os.unlink(self.cfg_path)
        os.symlink(real_cfg, self.cfg_path)

        res = self.run_inst("install", "--binary", self.fake_bin, check=False)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("symlink", res.stderr.lower())
        self.assertTrue(os.path.islink(self.cfg_path))
        self.assertEqual(os.readlink(self.cfg_path), real_cfg)
        self.assertEqual(self.read_bytes(real_cfg), orig_cfg)
        self.assertEqual(self.read_bytes(self.css_path), orig_css)
        self.assertFalse(os.path.exists(os.path.join(self.home, ".local", "bin", "okproxy")))
        self.assertFalse(os.path.exists(os.path.join(self.home, ".local", "bin", "azero-okproxy")))

        # Restore regular config, test symlinked style.css
        os.unlink(self.cfg_path)
        with open(self.cfg_path, "wb") as fh:
            fh.write(orig_cfg)

        real_css = os.path.join(self.tmp, "real-waybar-style.css")
        with open(real_css, "wb") as fh:
            fh.write(orig_css)
        os.unlink(self.css_path)
        os.symlink(real_css, self.css_path)

        res = self.run_inst("install", "--binary", self.fake_bin, check=False)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("symlink", res.stderr.lower())
        self.assertTrue(os.path.islink(self.css_path))
        self.assertEqual(os.readlink(self.css_path), real_css)
        self.assertEqual(self.read_bytes(real_css), orig_css)
        self.assertEqual(self.read_bytes(self.cfg_path), orig_cfg)
        self.assertFalse(os.path.exists(os.path.join(self.home, ".local", "bin", "okproxy")))

        # Also verify uninstall refuses if config became a symlink after install
        os.unlink(self.css_path)
        with open(self.css_path, "wb") as fh:
            fh.write(orig_css)
        self.run_inst("install", "--binary", self.fake_bin)
        installed_cfg = self.read_bytes(self.cfg_path)
        with open(real_cfg, "wb") as fh:
            fh.write(installed_cfg)
        os.unlink(self.cfg_path)
        os.symlink(real_cfg, self.cfg_path)

        ures = self.run_inst("uninstall", check=False)
        self.assertNotEqual(ures.returncode, 0)
        self.assertIn("symlink", ures.stderr.lower())
        self.assertTrue(os.path.islink(self.cfg_path))
        self.assertEqual(self.read_bytes(real_cfg), installed_cfg)

        # Dangling symlink for waybar config must also be refused before changing anything
        os.unlink(self.cfg_path)
        os.symlink(os.path.join(self.tmp, "does-not-exist"), self.cfg_path)
        dres = self.run_inst("install", "--binary", self.fake_bin, check=False)
        self.assertNotEqual(dres.returncode, 0)
        self.assertIn("symlink", dres.stderr.lower())
        self.assertTrue(os.path.islink(self.cfg_path))

    def test_halfway_systemctl_failure_allows_retry_and_uninstall(self):
        orig_cfg = self.read_bytes(self.cfg_path)
        orig_css = self.read_bytes(self.css_path)

        # Case A: fresh install fails at systemctl -> retry install succeeds -> uninstall clean
        with open(self.systemctl_fail, "w", encoding="utf-8") as fh:
            fh.write("fail\n")
        res = self.run_inst("install", "--binary", self.fake_bin, check=False)
        self.assertNotEqual(res.returncode, 0)
        # Waybar should not have been modified before systemctl succeeded
        self.assertEqual(self.read_bytes(self.cfg_path), orig_cfg)
        self.assertEqual(self.read_bytes(self.css_path), orig_css)

        # Fix systemctl and run install a second time
        os.unlink(self.systemctl_fail)
        self.run_inst("install", "--binary", self.fake_bin)
        self.assertIn(b'"custom/okproxy"', self.read_bytes(self.cfg_path))
        self.run_inst("uninstall")
        self.assertEqual(self.read_bytes(self.cfg_path), orig_cfg)
        self.assertEqual(self.read_bytes(self.css_path), orig_css)
        self.assertFalse(os.path.exists(os.path.join(self.home, ".local", "bin", "okproxy")))
        self.assertFalse(os.path.exists(os.path.join(self.home, ".local", "bin", "azero-okproxy")))
        self.assertFalse(os.path.exists(os.path.join(self.home, ".config", "systemd", "user", "okproxy-app.service")))

        # Case B: fresh install fails at systemctl -> uninstall cleans up even while systemctl still fails
        with open(self.systemctl_fail, "w", encoding="utf-8") as fh:
            fh.write("fail\n")
        res = self.run_inst("install", "--binary", self.fake_bin, check=False)
        self.assertNotEqual(res.returncode, 0)

        self.run_inst("uninstall")
        self.assertEqual(self.read_bytes(self.cfg_path), orig_cfg)
        self.assertEqual(self.read_bytes(self.css_path), orig_css)
        self.assertFalse(os.path.exists(os.path.join(self.home, ".local", "bin", "okproxy")))
        self.assertFalse(os.path.exists(os.path.join(self.home, ".local", "bin", "azero-okproxy")))
        self.assertFalse(os.path.exists(os.path.join(self.home, ".config", "systemd", "user", "okproxy-app.service")))
        self.assertFalse(os.path.exists(os.path.join(self.home, ".local", "share", "azero-okproxy")))

        # Case C: re-install fails at systemctl after user edited waybar config ->
        # uninstall still preserves user edit and removes all owned files cleanly.
        os.unlink(self.systemctl_fail)
        self.run_inst("install", "--binary", self.fake_bin)
        cfg_text = self.read_bytes(self.cfg_path).decode("utf-8")
        marker = "  // edited before failing reinstall\n"
        with open(self.cfg_path, "w", encoding="utf-8") as fh:
            fh.write(cfg_text.replace('"clock":', marker + '  "clock":', 1))

        with open(self.systemctl_fail, "w", encoding="utf-8") as fh:
            fh.write("fail\n")
        res = self.run_inst("install", "--binary", self.fake_bin, check=False)
        self.assertNotEqual(res.returncode, 0)

        self.run_inst("uninstall")
        final_cfg = self.read_bytes(self.cfg_path).decode("utf-8")
        self.assertIn(marker, final_cfg)
        self.assertNotIn('"custom/okproxy"', final_cfg)
        self.assertFalse(os.path.exists(os.path.join(self.home, ".local", "bin", "okproxy")))
        self.assertFalse(os.path.exists(os.path.join(self.home, ".local", "bin", "azero-okproxy")))
        self.assertFalse(os.path.exists(os.path.join(self.home, ".config", "systemd", "user", "okproxy-app.service")))


if __name__ == "__main__":
    unittest.main()
