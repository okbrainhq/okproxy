# OkProxy Menu Bar App for Azero OS (sway + waybar)

This directory (`linux/azero-bar/`) provides a native Azero OS menu bar module and GTK 3 control panel for the Go `okproxy` client, paired with a systemd user service so reloading sway or waybar never drops the tunnel.

## Components

- `linux/azero-bar/azero-okproxy`: Python 3 + GTK 3 / GLib program modeled on `/usr/local/bin/azero-net` and `/usr/local/bin/azero-level`:
  - `azero-okproxy --bar [--dev]`: waybar custom module emitting one JSON line per state change (one Symbols Nerd Font shield icon + Pango-escaped tooltip + CSS class). Reconnects automatically when the backend restarts.
  - `azero-okproxy [--dev] [--toggle]`: top-right floating GTK 3 control panel showing tunnel status, server, domains, local target, Start/Stop, Start automatically, registered key files (name, path, expiry, state, Use, Add key file… via native file chooser), and Open settings (opens the local web UI in the browser). With `--toggle`, a second click closes the panel and opening it closes sibling Azero bar panels (`azero-net`, `azero-volume`, `azero-light`). Placed at top-right at runtime via `swaymsg`, so no `~/.config/sway/config` edit is needed.
- `linux/azero-bar/okproxy-app.service` and `linux/azero-bar/okproxy-app-dev.service`: systemd user units running `okproxy app --menu-socket %t/okproxy-go/menu.sock` (or `--dev` and `%t/okproxy-go-dev/menu.sock`) under `default.target`.
- `scripts/deploy/azero-bar.sh`: per-user installer (`install`, `status`, `uninstall`, `--dev`, `--dry-run`, `--binary PATH`) requiring no `sudo`.

### Bar Icon States

| State | Glyph (Symbols Nerd Font) | CSS Class | Colour |
|---|---|---|---|
| Connected | `󰕥` (`U+F0565`, `shield-check`) | `connected` | `#d8d8d8` |
| Connecting / Reconnecting | `󱆤` (`U+F11A4`, `shield-sync`) | `connecting` / `reconnecting` | `#f2a33a` |
| Stopped | `󰒙` (`U+F0499`, `shield-outline`) | `stopped` | `#9c9c9c` |
| Failed | `󰻢` (`U+F0EE2`, `shield-alert`) | `failed` | `#e8705f` |
| App not running | `󰦟` (`U+F099F`, `shield-off-outline`) | `offline` | `#9c9c9c` |

## Install (Current User, No sudo)

Preview changes first:

```bash
scripts/deploy/azero-bar.sh install --dry-run
```

Install production instance (builds `./cmd/okproxy` or uses `--binary PATH`):

```bash
scripts/deploy/azero-bar.sh install
```

Install an isolated development instance side-by-side (`~/.okproxy-go-dev`, port `4782`, `$XDG_RUNTIME_DIR/okproxy-go-dev/menu.sock`, `custom/okproxy-dev`):

```bash
scripts/deploy/azero-bar.sh install --dev
```

What `install` changes:
- Installs `~/.local/bin/okproxy` (or `okproxy-dev`) and `~/.local/bin/azero-okproxy`.
- Installs and starts `~/.config/systemd/user/okproxy-app.service` (or `okproxy-app-dev.service`).
- Validates `~/.config/waybar/config` (JSONC with comments) and `~/.config/waybar/style.css`, saves exact backups under `~/.local/share/azero-okproxy/<mode>/`, inserts the `custom/okproxy` module right after `custom/net`, and reloads only the current session's `waybar` with `SIGUSR2`.
- Never edits `~/.config/sway/config`, `~/.okproxy`, or `~/.okproxy-dev`.
- Safe to run twice (idempotent); refuses with a clear error if `~/.config/waybar/config` or `style.css` is not in the expected Azero format or already contains unmanaged `custom/okproxy` entries.

Check status:

```bash
scripts/deploy/azero-bar.sh status
scripts/deploy/azero-bar.sh status --dev
```

## Remove

Preview removal:

```bash
scripts/deploy/azero-bar.sh uninstall --dry-run
```

Remove production or dev instance:

```bash
scripts/deploy/azero-bar.sh uninstall
scripts/deploy/azero-bar.sh uninstall --dev
```

`uninstall` stops and removes the systemd user unit, restores `~/.config/waybar/config` and `~/.config/waybar/style.css` byte-for-byte from backup (or surgically removes only that mode's marked block if both prod and dev were installed), and removes the installed binaries. User state in `~/.okproxy-go` / `~/.okproxy-go-dev` is left intact.

## Testing

All tests run in isolated temporary `HOME` and `XDG_RUNTIME_DIR` directories without touching the live desktop, `~/.config`, `~/.okproxy*`, or running services.

Unit tests (bar output for every state, Pango escaping, Unix socket protocol, auto-reconnect):

```bash
python3 -m unittest discover -s linux/azero-bar -p 'test_azero_okproxy.py' -v
```

Installer tests (dry-run, idempotent double install, byte-for-byte uninstall restore, dev side-by-side, refusal on unexpected/unmanaged configs):

```bash
python3 -m unittest discover -s linux/azero-bar -p 'test_installer.py' -v
```

Headless sway + waybar end-to-end check (captures screenshots and drives Start/Stop and Add key file):

```bash
python3 linux/azero-bar/test_headless_sway.py --binary /path/to/okproxy --out /tmp/azero-bar-shots
```

## Moving Into the Azero OS Repo

When promoting this bar app from `okproxy` into the Azero OS repository, make these changes:

1. **Package & paths**:
   - Install `okproxy` and `azero-okproxy` to `/usr/local/bin/` (instead of `~/.local/bin/`).
   - Ship `okproxy-app.service` in `/usr/lib/systemd/user/` (with `ExecStart=/usr/local/bin/okproxy app --menu-socket %t/okproxy-go/menu.sock`) and enable via preset or first-login setup if desired.
2. **`/usr/local/bin/azero-open`**:
   - Add `okproxy` to `panel()`'s sibling list (`for p in net volume light okproxy; do ...`).
   - Add an `okproxy) panel okproxy; exec azero-okproxy ;;` case and update the usage line.
3. **Waybar config & style (`~/.config/waybar/config` and `style.css`)**:
   - Add `"custom/okproxy"` to `"modules-right"` next to `"custom/net"`.
   - Add `"custom/okproxy": { "exec": "azero-okproxy --bar", "return-type": "json", "restart-interval": 5, "on-click": "azero-open okproxy" },`.
   - Add `#custom-okproxy` to the status icon selector group (`#custom-net, #custom-okproxy, #wireplumber, #backlight, #battery`) and add its hover and state color rules (`.connecting, .reconnecting`, `.failed`, `.stopped, .offline`) directly in `style.css`.
4. **Sway config (`~/.config/sway/config`)**:
   - Add `for_window [app_id="^azero-okproxy$"] floating enable, sticky enable, border pixel 1, move position 100 ppt 0, move left 446` next to `azero-net` so sway places the window before first paint (runtime placement in `azero-okproxy` becomes a harmless fallback or can be removed).
5. **Bar width test (`azero/tests/u1-bar.sh`)**:
   - Re-run `u1-bar.sh` at `1920x1080` and `2560x1600 @1.75` (1462 px logical width) to confirm the added single-icon `custom/okproxy` module still leaves comfortable margin and never causes waybar right/left overlap.
