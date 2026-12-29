# Installing OkProxy Go Side-by-Side on macOS

This guide installs **OkProxy Go** alongside the existing legacy **OkProxy Client** app on macOS so you can connect to a **new Go server** and switch clients one at a time without touching your working setup.

## Isolation Guarantees

`OkProxy Go` is completely separate from the legacy Node-based app in every dimension:

| Dimension | Legacy App (Untouched) | OkProxy Go (Prod) | OkProxy Go Dev (`--dev`) |
|---|---|---|---|
| **App bundle** | `/Applications/OkProxy Client.app` | `~/Applications/OkProxy Go.app` | `~/Applications/OkProxy Go-Dev.app` |
| **Bundle ID** | `hq.okbrain.okproxy.client` | `hq.okbrain.okproxy.go` | `hq.okbrain.okproxy.go.dev` |
| **Process name** | `OkProxyClient` | `OkProxyGo` | `OkProxyGo-Dev` |
| **State directory** | `~/.okproxy` | `~/.okproxy-go` | `~/.okproxy-go-dev` |
| **Local web UI** | *(native window)* | `http://127.0.0.1:4781/` | `http://127.0.0.1:4782/` |
| **Menu bar icon** | Globe (`network`) | Shield with bolt (`bolt.shield`) | Filled shield with bolt (`bolt.shield.fill`) |
| **Menu title** | `OkProxy Client` | `OkProxy Go` | `OkProxy Go Dev` |
| **Legacy prefs import** | Reads `hq.okbrain.okproxy.client` | **Disabled (`AppImportLegacy = false`)** | **Disabled (`AppImportLegacy = false`)** |

Because `AppImportLegacy` is `false` on both production and dev builds:
- `OkProxy Go` **never** reads `hq.okbrain.okproxy.client` preferences (`UserDefaults`).
- It **never** reads or writes `~/.okproxy` or `~/.okproxy-dev`.
- It **never** imports old server addresses, old domains, or old client certificates.
- The server endpoint always comes from the new `.okproxy` identity file issued by your new server's CA.

## Why `~/Applications` (No `sudo`)

`scripts/deploy/mac-fresh.sh` installs into your user Applications folder (`~/Applications/OkProxy Go.app`) by default:
- **No `sudo` or root required** (the script refuses to run as root).
- **Avoids `/Applications` App Management (TCC) blocks** when installing or updating from Terminal or over SSH.
- **Cannot collide with `/Applications/OkProxy Client.app`**, which stays installed and running untouched.
- macOS Spotlight, Launchpad, and **System Settings -> General -> Login Items** all support apps in `~/Applications`.

## 1. Build the App Bundle

Building writes only to `macos/dist/` and installs nothing:

```bash
# Production side-by-side bundle -> macos/dist/OkProxy Go.app
macos/scripts/build.sh --prod

# Optional dev bundle -> macos/dist/OkProxy Go-Dev.app
macos/scripts/build.sh --dev
```

The embedded `okproxy` binary is built with `CGO_ENABLED=0` and version-stamped, and the bundle is ad-hoc signed (`codesign --verify --deep --strict`).

## 2. Dry Run First

Always preview the install with `--dry-run`. It runs every validation check (bundle structure, bundle ID, `AppImportLegacy=false`, code signature, target/domain syntax, and `okproxy ca inspect` on any `--identity` file) without modifying any files or processes:

```bash
# Minimal fresh install (configure identity and target in the web UI after launch)
scripts/deploy/mac-fresh.sh install --dry-run

# Or pre-seed a fresh client identity and local target
scripts/deploy/mac-fresh.sh install \
  --identity ~/mac-new.okproxy \
  --target localhost:3000 \
  --multipath \
  --autostart \
  --dry-run
```

Confirm in the dry-run output that:
- `App` points to `~/Applications/OkProxy Go.app`
- `State dir` is `~/.okproxy-go` (never `~/.okproxy`)
- `Identity` shows the **new** server address (`server=...`)

## 3. Install and Launch

Run the same command without `--dry-run`:

```bash
scripts/deploy/mac-fresh.sh install
```

Or with pre-seeded identity/settings:

```bash
scripts/deploy/mac-fresh.sh install \
  --identity ~/mac-new.okproxy \
  --target localhost:3000 \
  --multipath \
  --autostart
```

Use `--no-launch` if you want to install the bundle and state without opening it yet.

After launching:
1. Click the **shield-bolt** icon in the menu bar (`OkProxy Go`) -> **Add Key File…** to register a `.okproxy` client key file in place by path, switch keys from the **Client Key** submenu, or choose **Open OkProxy Go** (or visit `http://127.0.0.1:4781/`).
2. Set your local target (`host:port`) for the active key and start the tunnel.
3. Optionally add `~/Applications/OkProxy Go.app` under **System Settings -> General -> Login Items** so it starts after a Mac reboot, and enable **Start Automatically** in the menu bar or web UI.

## Where to Store `.okproxy` Key Files

**`~/.okproxy-keys/` is the best place to store client key files on macOS** (with `0700` on the folder and `0600` on each `.okproxy` file):

```bash
mkdir -p ~/.okproxy-keys
chmod 700 ~/.okproxy-keys
mv /path/to/laptop.okproxy ~/.okproxy-keys/
chmod 600 ~/.okproxy-keys/laptop.okproxy
```

- **Avoid keeping key files in `~/Downloads`, `~/Desktop`, or `~/Documents`:** macOS protects those folders with TCC folder permissions, so referencing a key file stored there makes macOS ask for folder access permission again later (for example after an app rebuild or update) and can block automatic reconnects.
- **No unsolicited prompts:** OkProxy Go never scans `~/Downloads`, `~/Desktop`, or `~/Documents`. In the web UI, automatic discovery only checks `~/` and `~/.okproxy-keys/`, and **Add Key File…** opens the native file picker directly in `~/.okproxy-keys/` when that folder exists.
- **Used in place:** Key files added by path are never copied, modified, or deleted by OkProxy Go, and are re-read on tunnel start so replacing a file with a renewed key takes effect on restart.

## 4. Check Status

```bash
scripts/deploy/mac-fresh.sh status
```

Shows the installed bundle version and ID, whether `OkProxyGo` / `okproxy` processes from that bundle are running, whether `~/.okproxy-go/identity.okproxy` and `settings.json` exist, and whether `http://127.0.0.1:4781/` is responding.

## 5. Updating OkProxy Go

Rebuild and re-run `install` with `--restart` (stops **only** `~/Applications/OkProxy Go.app` cleanly via `SIGTERM`, keeps your existing `~/.okproxy-go/identity.okproxy` and `settings.json`, swaps the bundle, and relaunches):

```bash
macos/scripts/build.sh --prod
scripts/deploy/mac-fresh.sh install --restart --dry-run
scripts/deploy/mac-fresh.sh install --restart
```

## 6. Switching One Client at a Time & Uninstalling

While migrating clients one at a time:
- Both `OkProxy Client` (old server) and `OkProxy Go` (new server) can run simultaneously on the same Mac as long as they serve separate domains or while you test the new server before updating DNS.
- Once a Mac has fully moved to the new server and you no longer need the old client, you can quit `/Applications/OkProxy Client.app` manually on your own schedule.
- To remove **only** `OkProxy Go` (leaving `/Applications/OkProxy Client.app` and `~/.okproxy` untouched):

```bash
# Preview removal
scripts/deploy/mac-fresh.sh uninstall --dry-run

# Remove app only (keeps ~/.okproxy-go)
scripts/deploy/mac-fresh.sh uninstall

# Remove app AND ~/.okproxy-go
scripts/deploy/mac-fresh.sh uninstall --purge-state
```

## Dev Instance (`--dev`)

All actions accept `--dev` to build, install, inspect, or remove `~/Applications/OkProxy Go-Dev.app` with state in `~/.okproxy-go-dev` and local web UI on port `4782`:

```bash
macos/scripts/build.sh --dev
scripts/deploy/mac-fresh.sh install --dev --dry-run
scripts/deploy/mac-fresh.sh install --dev
scripts/deploy/mac-fresh.sh status --dev
scripts/deploy/mac-fresh.sh uninstall --dev --purge-state
```
