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
        # Writing text to self.systemctl_disable_fail makes `disable` fail with that message.
        # Writing text to self.systemctl_show_out sets output of `systemctl --user show`.
        self.systemctl_fail = os.path.join(self.tmp, "systemctl.fail")
        self.systemctl_disable_fail = os.path.join(self.tmp, "systemctl.disable.fail")
        self.systemctl_show_out = os.path.join(self.tmp, "systemctl.show.out")
        fake_systemctl = os.path.join(self.fake_tools, "systemctl")
        with open(fake_systemctl, "w", encoding="utf-8") as fh:
            fh.write(
                "#!/bin/sh\n"
                f'echo "$*" >> "{self.systemctl_log}"\n'
                f'if [ -f "{self.systemctl_fail}" ]; then\n'
                '  echo "Failed to connect to user scope bus" >&2\n'
                "  exit 1\n"
                "fi\n"
                'if [ "$1" = "--user" ] && [ "$2" = "disable" ] && '
                f'[ -f "{self.systemctl_disable_fail}" ]; then\n'
                f'  cat "{self.systemctl_disable_fail}" >&2\n'
                "  exit 1\n"
                "fi\n"
                'if [ "$1" = "--user" ] && [ "$2" = "show" ]; then\n'
                f'  if [ -f "{self.systemctl_show_out}" ]; then\n'
                f'    cat "{self.systemctl_show_out}"\n'
                "    exit 0\n"
                "  fi\n"
                '  printf "LoadState=loaded\\nActiveState=active\\nUnitFileState=enabled\\n"\n'
                "  exit 0\n"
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

        # Case B: fresh install fails at systemctl -> while systemctl still fails,
        # uninstall refuses to delete owned files/manifest (M5); once systemctl recovers,
        # uninstall cleans up everything cleanly.
        with open(self.systemctl_fail, "w", encoding="utf-8") as fh:
            fh.write("fail\n")
        res = self.run_inst("install", "--binary", self.fake_bin, check=False)
        self.assertNotEqual(res.returncode, 0)

        ures_fail = self.run_inst("uninstall", check=False)
        self.assertNotEqual(ures_fail.returncode, 0)
        self.assertIn("Failed to connect to user scope bus", ures_fail.stderr)
        self.assertTrue(os.path.exists(os.path.join(self.home, ".local", "bin", "okproxy")))
        self.assertTrue(os.path.exists(os.path.join(self.home, ".local", "share", "azero-okproxy", "prod", "manifest.json")))

        os.unlink(self.systemctl_fail)
        self.run_inst("uninstall")
        self.assertEqual(self.read_bytes(self.cfg_path), orig_cfg)
        self.assertEqual(self.read_bytes(self.css_path), orig_css)
        self.assertFalse(os.path.exists(os.path.join(self.home, ".local", "bin", "okproxy")))
        self.assertFalse(os.path.exists(os.path.join(self.home, ".local", "bin", "azero-okproxy")))
        self.assertFalse(os.path.exists(os.path.join(self.home, ".config", "systemd", "user", "okproxy-app.service")))
        self.assertFalse(os.path.exists(os.path.join(self.home, ".local", "share", "azero-okproxy")))

        # Case C: re-install fails at systemctl after user edited waybar config ->
        # while systemctl fails, uninstall refuses and keeps files; once systemctl recovers,
        # uninstall preserves user edit and removes all owned files cleanly.
        self.run_inst("install", "--binary", self.fake_bin)
        cfg_text = self.read_bytes(self.cfg_path).decode("utf-8")
        marker = "  // edited before failing reinstall\n"
        with open(self.cfg_path, "w", encoding="utf-8") as fh:
            fh.write(cfg_text.replace('"clock":', marker + '  "clock":', 1))

        with open(self.systemctl_fail, "w", encoding="utf-8") as fh:
            fh.write("fail\n")
        res = self.run_inst("install", "--binary", self.fake_bin, check=False)
        self.assertNotEqual(res.returncode, 0)

        ures_fail = self.run_inst("uninstall", check=False)
        self.assertNotEqual(ures_fail.returncode, 0)
        self.assertIn("Failed to connect to user scope bus", ures_fail.stderr)

        os.unlink(self.systemctl_fail)
        self.run_inst("uninstall")
        final_cfg = self.read_bytes(self.cfg_path).decode("utf-8")
        self.assertIn(marker, final_cfg)
        self.assertNotIn('"custom/okproxy"', final_cfg)
        self.assertFalse(os.path.exists(os.path.join(self.home, ".local", "bin", "okproxy")))
        self.assertFalse(os.path.exists(os.path.join(self.home, ".local", "bin", "azero-okproxy")))
        self.assertFalse(os.path.exists(os.path.join(self.home, ".config", "systemd", "user", "okproxy-app.service")))

    def test_m4_refuses_edited_waybar_blocks_on_uninstall_and_reinstall(self):
        self.run_inst("install", "--binary", self.fake_bin)
        orig_installed_cfg = self.read_bytes(self.cfg_path)
        orig_installed_css = self.read_bytes(self.css_path)
        okproxy_bin = os.path.join(self.home, ".local", "bin", "okproxy")
        unit_file = os.path.join(self.home, ".config", "systemd", "user", "okproxy-app.service")

        # Insert an unrelated entry inside our marked config block (just above end marker)
        cfg_text = orig_installed_cfg.decode("utf-8")
        custom_entry = '  "custom/battery": { "format": "{capacity}%" },\n'
        edited_cfg = cfg_text.replace("  // azero-okproxy:end prod\n", custom_entry + "  // azero-okproxy:end prod\n", 1)
        self.assertNotEqual(edited_cfg, cfg_text)
        with open(self.cfg_path, "w", encoding="utf-8") as fh:
            fh.write(edited_cfg)

        # Uninstall MUST refuse before changing anything and say what to remove by hand
        ures = self.run_inst("uninstall", check=False)
        self.assertNotEqual(ures.returncode, 0, "uninstall should refuse edited config block")
        self.assertEqual(self.read_bytes(self.cfg_path).decode("utf-8"), edited_cfg)
        self.assertIn("custom/okproxy", ures.stderr)
        self.assertTrue(os.path.isfile(okproxy_bin))
        self.assertTrue(os.path.isfile(unit_file))

        # Re-install MUST also refuse before wiping the user's edit inside the block
        ires = self.run_inst("install", "--binary", self.fake_bin, check=False)
        self.assertNotEqual(ires.returncode, 0, "reinstall should refuse edited config block")
        self.assertEqual(self.read_bytes(self.cfg_path).decode("utf-8"), edited_cfg)

        # Restore clean config, now edit inside our marked style.css block
        with open(self.cfg_path, "wb") as fh:
            fh.write(orig_installed_cfg)
        css_text = orig_installed_css.decode("utf-8")
        edited_css = css_text.replace(
            "/* azero-okproxy:end prod */\n",
            "#custom-battery { color: #ffffff; }\n/* azero-okproxy:end prod */\n",
            1,
        )
        self.assertNotEqual(edited_css, css_text)
        with open(self.css_path, "w", encoding="utf-8") as fh:
            fh.write(edited_css)

        ures = self.run_inst("uninstall", check=False)
        self.assertNotEqual(ures.returncode, 0, "uninstall should refuse edited style block")
        self.assertEqual(self.read_bytes(self.css_path).decode("utf-8"), edited_css)
        self.assertIn("#custom-okproxy", ures.stderr)
        self.assertTrue(os.path.isfile(okproxy_bin))

        ires = self.run_inst("install", "--binary", self.fake_bin, check=False)
        self.assertNotEqual(ires.returncode, 0, "reinstall should refuse edited style block")
        self.assertEqual(self.read_bytes(self.css_path).decode("utf-8"), edited_css)

    def test_m4_never_deletes_unowned_or_modified_safety_backups(self):
        meta_dir = os.path.join(self.home, ".local", "share", "azero-okproxy", "prod")
        os.makedirs(meta_dir, exist_ok=True)
        cfg_orig = os.path.join(meta_dir, "waybar-config.orig")
        css_orig = os.path.join(meta_dir, "waybar-style.css.orig")
        unowned_cfg = b"// precious pre-existing user backup\n"
        unowned_css = b"/* precious pre-existing css backup */\n"
        with open(cfg_orig, "wb") as fh:
            fh.write(unowned_cfg)
        with open(css_orig, "wb") as fh:
            fh.write(unowned_css)

        # Uninstall with no manifest must NOT delete unowned backups even when live files exist
        self.run_inst("uninstall")
        self.assertEqual(self.read_bytes(cfg_orig), unowned_cfg)
        self.assertEqual(self.read_bytes(css_orig), unowned_css)

        # Install when backups already exist (not created by this install), then uninstall:
        # those pre-existing backups must still NOT be deleted!
        self.run_inst("install", "--binary", self.fake_bin)
        ures = self.run_inst("uninstall")
        self.assertEqual(self.read_bytes(cfg_orig), unowned_cfg)
        self.assertEqual(self.read_bytes(css_orig), unowned_css)
        self.assertIn("waybar-config.orig", ures.stdout)

        # Clean up pre-existing backups, do a fresh install, then modify our backup ->
        # uninstall must NOT delete a modified backup.
        os.unlink(cfg_orig)
        os.unlink(css_orig)
        self.run_inst("install", "--binary", self.fake_bin)
        modified_backup = b"// user edited the backup file\n"
        with open(cfg_orig, "wb") as fh:
            fh.write(modified_backup)
        ures = self.run_inst("uninstall")
        self.assertEqual(self.read_bytes(cfg_orig), modified_backup)
        self.assertFalse(os.path.exists(css_orig))

    def test_m5_uninstall_fails_and_keeps_files_when_service_cannot_stop(self):
        orig_cfg = self.read_bytes(self.cfg_path)
        self.run_inst("install", "--binary", self.fake_bin)
        installed_cfg = self.read_bytes(self.cfg_path)
        okproxy_bin = os.path.join(self.home, ".local", "bin", "okproxy")
        bar_bin = os.path.join(self.home, ".local", "bin", "azero-okproxy")
        unit_file = os.path.join(self.home, ".config", "systemd", "user", "okproxy-app.service")
        manifest_file = os.path.join(self.home, ".local", "share", "azero-okproxy", "prod", "manifest.json")

        # Make systemctl disable --now fail while service is still active
        with open(self.systemctl_disable_fail, "w", encoding="utf-8") as fh:
            fh.write("Failed to stop okproxy-app.service: unit busy\n")

        ures = self.run_inst("uninstall", check=False)
        self.assertNotEqual(ures.returncode, 0, "uninstall must fail when service cannot be stopped")
        self.assertIn("unit busy", ures.stderr)
        self.assertNotIn("Uninstalled", ures.stdout)
        # All files, manifest, and waybar edits must remain intact for retry
        self.assertTrue(os.path.isfile(okproxy_bin))
        self.assertTrue(os.path.isfile(bar_bin))
        self.assertTrue(os.path.isfile(unit_file))
        self.assertTrue(os.path.isfile(manifest_file))
        self.assertEqual(self.read_bytes(self.cfg_path), installed_cfg)

        # Once systemctl succeeds, retry uninstall removes everything cleanly
        os.unlink(self.systemctl_disable_fail)
        self.run_inst("uninstall")
        self.assertEqual(self.read_bytes(self.cfg_path), orig_cfg)
        self.assertFalse(os.path.exists(okproxy_bin))
        self.assertFalse(os.path.exists(bar_bin))
        self.assertFalse(os.path.exists(unit_file))
        self.assertFalse(os.path.exists(manifest_file))

        # Positive absent/inactive unit case: unit file removed manually, disable fails
        # with not-found, but `systemctl --user show` confirms LoadState=not-found & ActiveState=inactive
        self.run_inst("install", "--binary", self.fake_bin)
        os.unlink(unit_file)
        with open(self.systemctl_disable_fail, "w", encoding="utf-8") as fh:
            fh.write("Failed to disable unit: Unit file okproxy-app.service does not exist.\n")
        with open(self.systemctl_show_out, "w", encoding="utf-8") as fh:
            fh.write("LoadState=not-found\nActiveState=inactive\nUnitFileState=\n")
        self.run_inst("uninstall")
        self.assertEqual(self.read_bytes(self.cfg_path), orig_cfg)
        self.assertFalse(os.path.exists(okproxy_bin))

    def test_n1_refuses_uninstall_when_multiline_modules_right_leaves_entry(self):
        self.run_inst("install", "--binary", self.fake_bin)
        okproxy_bin = os.path.join(self.home, ".local", "bin", "okproxy")
        unit_file = os.path.join(self.home, ".config", "systemd", "user", "okproxy-app.service")

        # Wrap modules-right across two lines after install
        cfg_text = self.read_bytes(self.cfg_path).decode("utf-8")
        wrapped_cfg = cfg_text.replace(
            '"custom/net", "custom/okproxy",',
            '"custom/net",\n    "custom/okproxy",',
            1,
        )
        self.assertNotEqual(wrapped_cfg, cfg_text)
        with open(self.cfg_path, "w", encoding="utf-8") as fh:
            fh.write(wrapped_cfg)

        # Uninstall MUST fail before modifying waybar config or removing files,
        # and report the exact entry to remove manually
        ures = self.run_inst("uninstall", check=False)
        self.assertNotEqual(ures.returncode, 0, "uninstall must fail if module stays in multiline modules-right")
        self.assertIn("custom/okproxy", ures.stderr)
        self.assertIn("modules-right", ures.stderr)
        self.assertEqual(self.read_bytes(self.cfg_path).decode("utf-8"), wrapped_cfg)
        self.assertTrue(os.path.isfile(okproxy_bin))
        self.assertTrue(os.path.isfile(unit_file))

        # Also test module moved into modules-left: uninstall must refuse before changing anything
        moved_cfg = cfg_text.replace(', "custom/okproxy"', "", 1).replace(
            '"modules-left": [',
            '"modules-left": ["custom/okproxy", ',
            1,
        )
        with open(self.cfg_path, "w", encoding="utf-8") as fh:
            fh.write(moved_cfg)
        ures2 = self.run_inst("uninstall", check=False)
        self.assertNotEqual(ures2.returncode, 0, "uninstall must fail if module remains in modules-left")
        self.assertIn("modules-left", ures2.stderr)
        self.assertEqual(self.read_bytes(self.cfg_path).decode("utf-8"), moved_cfg)


if __name__ == "__main__":
    unittest.main()
