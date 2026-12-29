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

Always preview the install with `--dry-run`. It runs every validation check (bundle structure, bundle ID, `AppImportLegacy=false`, code signature, and any optional flags) without modifying any files or processes:

```bash
scripts/deploy/mac-fresh.sh install --dry-run
```

Confirm in the dry-run output that:
- `App` points to `~/Applications/OkProxy Go.app`
- `State dir` is `~/.okproxy-go` (never `~/.okproxy`)

## 3. Install and Launch

Run the same command without `--dry-run`:

```bash
scripts/deploy/mac-fresh.sh install
```

Use `--no-launch` if you want to install the bundle and state directory without opening the app yet.

After launching:
1. Click the **shield-bolt** icon in the menu bar (`OkProxy Go`) -> **Add Key File…** to register a `.okproxy` client key file in place by path (recommended location: `~/.okproxy-keys/`), switch keys from the **Client Key** submenu, or choose **Open OkProxy Go** (or visit `http://127.0.0.1:4781/`).
2. Set your local target (`host:port`) for the active key in the web UI and start the tunnel.
3. Optionally add `~/Applications/OkProxy Go.app` under **System Settings -> General -> Login Items** so it starts after a Mac reboot, and enable **Start Automatically** in the menu bar or web UI.

> Note: `mac-fresh.sh` still accepts legacy `--identity` / `--target` / `--domain` / `--autostart` pre-seeding flags, which write `~/.okproxy-go/identity.okproxy` and top-level fields in `settings.json`. Current `okproxy app` does not auto-migrate `identity.okproxy` and ignores top-level `target` and `domains` in `settings.json` (each registered key stores its own routing settings). Any file placed at `~/.okproxy-go/identity.okproxy` appears in the web UI's **Found** list so you can register it in one click and set its local target there.

## Where to Store `.okproxy` Key Files

**`~/.okproxy-keys/` is the best place to store client key files on macOS** (with `0700` on the folder and `0600` on each `.okproxy` file):

```bash
mkdir -p ~/.okproxy-keys
chmod 700 ~/.okproxy-keys
mv /path/to/laptop.okproxy ~/.okproxy-keys/
chmod 600 ~/.okproxy-keys/laptop.okproxy
```

- **Avoid keeping key files in `~/Downloads`, `~/Desktop`, or `~/Documents`:** macOS protects those folders with TCC folder permissions, so referencing a key file stored there makes macOS ask for folder access permission again later (for example after an app rebuild or update) and can block automatic reconnects.
- **No unsolicited prompts:** OkProxy Go never scans `~/Downloads`, `~/Desktop`, or `~/Documents`. In the web UI, automatic discovery only checks `~/`, `~/.okproxy-keys/`, and any unregistered `identity.okproxy` in the state directory, and **Add Key File…** opens the native file picker directly in `~/.okproxy-keys/` when that folder exists.
- **Used in place:** Key files added by path are never copied, modified, or deleted by OkProxy Go, and are re-read on tunnel start so replacing a file with a renewed key takes effect on restart.

## 4. Check Status

```bash
scripts/deploy/mac-fresh.sh status
```

Shows the installed bundle version and ID, whether `OkProxyGo` / `okproxy` processes from that bundle are running, whether `settings.json` (and any legacy `~/.okproxy-go/identity.okproxy`) exist, and whether `http://127.0.0.1:4781/` is responding.

## 5. Updating OkProxy Go

Rebuild and re-run `install` with `--restart` (stops **only** `~/Applications/OkProxy Go.app` cleanly via `SIGTERM`, keeps your existing `~/.okproxy-go/` state — `settings.json`, registered keys, and any imported copies under `identities/` — swaps the bundle, and relaunches):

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
