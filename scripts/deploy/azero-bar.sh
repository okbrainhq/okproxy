#!/usr/bin/env bash
# Per-user installer for the OkProxy Go Azero OS bar app and systemd user service.
# Installs without sudo into ~/.local/bin, ~/.config/systemd/user, and ~/.config/waybar.
# Never edits ~/.config/sway/config, ~/.okproxy, or ~/.okproxy-dev.
set -euo pipefail

usage() {
    cat <<'TEXT'
usage: scripts/deploy/azero-bar.sh ACTION [options]

  install     build/install okproxy, azero-okproxy, systemd user unit, and waybar module
  status      show installed files, systemd user unit state, socket, and waybar wiring
  uninstall   stop/remove user unit, remove managed waybar edits, remove owned binaries

Options:
  --dev           operate on the isolated development instance (okproxy-go-dev / custom/okproxy-dev)
  --binary PATH   use an existing okproxy binary instead of building ./cmd/okproxy
  --dry-run       validate configs and print planned actions without modifying anything
  -h, --help      show this help
TEXT
}

say() { printf '%s\n' "$*"; }
die() { printf 'azero-bar.sh: %s\n' "$*" >&2; exit 1; }

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
REPO_ROOT=$(cd "$SCRIPT_DIR/../.." && pwd)
SRC_DIR="$REPO_ROOT/linux/azero-bar"

ACTION=""
DEV=0
DRY_RUN=0
BINARY_ARG=""

while [ $# -gt 0 ]; do
    case "$1" in
        install|status|uninstall)
            [ -z "$ACTION" ] || die "unexpected extra action: $1"
            ACTION="$1"
            ;;
        --dev)
            DEV=1
            ;;
        --dry-run)
            DRY_RUN=1
            ;;
        --binary)
            shift
            [ $# -gt 0 ] || die "--binary requires a path"
            BINARY_ARG="$1"
            ;;
        --binary=*)
            BINARY_ARG="${1#--binary=}"
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            die "unknown argument: $1"
            ;;
    esac
    shift
done

[ -n "$ACTION" ] || { usage >&2; exit 2; }
[ "$(id -u)" -ne 0 ] || die "run as your desktop user without sudo"

XDG_CONFIG_HOME=${XDG_CONFIG_HOME:-"$HOME/.config"}
XDG_DATA_HOME=${XDG_DATA_HOME:-"$HOME/.local/share"}
XDG_RUNTIME_DIR=${XDG_RUNTIME_DIR:-"/run/user/$(id -u)"}
BIN_DIR=${XDG_BIN_HOME:-"$HOME/.local/bin"}

if [ "$DEV" -eq 1 ]; then
    MODE="dev"
    OTHER_MODE="prod"
    OKPROXY_BIN="$BIN_DIR/okproxy-dev"
    UNIT_NAME="okproxy-app-dev.service"
    MODULE_NAME="custom/okproxy-dev"
    CSS_ID="custom-okproxy-dev"
    SOCK_PATH="$XDG_RUNTIME_DIR/okproxy-go-dev/menu.sock"
    STATE_DIR_APP="$HOME/.okproxy-go-dev"
else
    MODE="prod"
    OTHER_MODE="dev"
    OKPROXY_BIN="$BIN_DIR/okproxy"
    UNIT_NAME="okproxy-app.service"
    MODULE_NAME="custom/okproxy"
    CSS_ID="custom-okproxy"
    SOCK_PATH="$XDG_RUNTIME_DIR/okproxy-go/menu.sock"
    STATE_DIR_APP="$HOME/.okproxy-go"
fi

BAR_BIN="$BIN_DIR/azero-okproxy"
UNIT_DIR="$XDG_CONFIG_HOME/systemd/user"
UNIT_PATH="$UNIT_DIR/$UNIT_NAME"
UNIT_SRC="$SRC_DIR/$UNIT_NAME"
WAYBAR_DIR="$XDG_CONFIG_HOME/waybar"
WAYBAR_CFG="$WAYBAR_DIR/config"
WAYBAR_CSS="$WAYBAR_DIR/style.css"
META_ROOT="$XDG_DATA_HOME/azero-okproxy"
META_DIR="$META_ROOT/$MODE"
OTHER_META_DIR="$META_ROOT/$OTHER_MODE"

command -v python3 >/dev/null 2>&1 || die "python3 is required"

# Embedded Python helper for symlink safety, file ownership tracking (path + sha256),
# strict JSONC validation, atomic surgical waybar config/style patching, and exact
# surgical uninstall (never overwriting user files with stale backups).
run_helper() {
    local subcmd="$1"
    shift
    python3 - \
        "$subcmd" "$MODE" "$OTHER_MODE" "$MODULE_NAME" "$CSS_ID" \
        "$OKPROXY_BIN" "$BAR_BIN" "$UNIT_PATH" \
        "$WAYBAR_CFG" "$WAYBAR_CSS" "$META_DIR" "$OTHER_META_DIR" "$DRY_RUN" \
        "$@" <<'PY'
import hashlib
import json
import os
import re
import sys
import tempfile

(
    subcmd,
    mode,
    other_mode,
    module_name,
    css_id,
    okproxy_bin,
    bar_bin,
    unit_path,
    cfg_path,
    css_path,
    meta_dir,
    other_meta_dir,
    dry_run_s,
) = sys.argv[1:14]
extra_args = sys.argv[14:]
dry_run = dry_run_s == "1"

CFG_BEGIN = f"  // azero-okproxy:begin {mode}"
CFG_END = f"  // azero-okproxy:end {mode}"
CSS_BEGIN = f"/* azero-okproxy:begin {mode} */"
CSS_END = f"/* azero-okproxy:end {mode} */"

CFG_ORIG = os.path.join(meta_dir, "waybar-config.orig")
CSS_ORIG = os.path.join(meta_dir, "waybar-style.css.orig")
MANIFEST = os.path.join(meta_dir, "manifest.json")
OTHER_MANIFEST = os.path.join(other_meta_dir, "manifest.json")


def fail(msg):
    sys.stderr.write(f"azero-bar.sh: {msg}\n")
    sys.exit(1)


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def strip_jsonc(text):
    """Strip // and /* */ comments outside JSON string literals."""
    out = []
    i = 0
    n = len(text)
    in_str = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                if text[i] == "\n":
                    out.append("\n")
                i += 1
            if i + 1 >= n:
                fail("unterminated /* comment in waybar config")
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def parse_jsonc(text, label):
    try:
        data = json.loads(strip_jsonc(text))
    except ValueError as e:
        fail(f"{label} is not valid JSONC: {e}")
    if not isinstance(data, dict):
        fail(f"{label} must be a JSON object at top level")
    return data


def atomic_write(path, data):
    if os.path.islink(path):
        fail(f"refusing to write over symlink: {path}")
    parent = os.path.dirname(path) or "."
    os.makedirs(parent, exist_ok=True)
    st = os.stat(path) if os.path.exists(path) else None
    fd, tmp = tempfile.mkstemp(dir=parent, prefix=".azero-bar.")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        if st is not None:
            os.chmod(tmp, st.st_mode & 0o777)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def load_manifest(path=MANIFEST):
    if os.path.isfile(path) and not os.path.islink(path):
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict):
            return data
    return {}


def save_manifest(data, path=MANIFEST):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    atomic_write(path, (json.dumps(data, indent=2) + "\n").encode("utf-8"))


def check_waybar_not_symlink(require_exist=True):
    if os.path.islink(cfg_path):
        fail(f"waybar config at {cfg_path} is a symlink; refusing to modify")
    if require_exist and not os.path.isfile(cfg_path):
        fail(f"waybar config not found at {cfg_path}")
    if os.path.islink(css_path):
        fail(f"waybar style.css at {css_path} is a symlink; refusing to modify")
    if require_exist and not os.path.isfile(css_path):
        fail(f"waybar style.css not found at {css_path}")


def recorded_entry(manifest, key, target_path):
    files = manifest.get("files")
    if not isinstance(files, dict):
        return None
    entry = files.get(key)
    if (
        isinstance(entry, dict)
        and entry.get("path") == target_path
        and isinstance(entry.get("sha256"), str)
    ):
        return entry
    return None


def inspect_managed_file(key, target_path, for_uninstall=False):
    manifest = load_manifest(MANIFEST)
    other_manifest = load_manifest(OTHER_MANIFEST)

    if for_uninstall and key == "bar_bin":
        if recorded_entry(other_manifest, "bar_bin", target_path) is not None:
            return "kept_shared"

    entry = recorded_entry(manifest, key, target_path)
    if entry is None and not for_uninstall and key == "bar_bin":
        entry = recorded_entry(other_manifest, "bar_bin", target_path)

    if not os.path.lexists(target_path):
        return "missing_owned" if entry is not None else "missing"

    if os.path.islink(target_path):
        return "symlink"

    if not os.path.isfile(target_path):
        return "non_regular"

    if entry is None:
        return "untracked"

    if sha256_file(target_path) == entry["sha256"]:
        return "owned"

    return "modified"


def check_install_targets():
    targets = [
        ("okproxy_bin", okproxy_bin),
        ("bar_bin", bar_bin),
        ("unit", unit_path),
    ]
    for key, target_path in targets:
        state = inspect_managed_file(key, target_path, for_uninstall=False)
        if state in ("missing", "missing_owned", "owned"):
            continue
        if state == "symlink":
            fail(f"refusing to overwrite existing symlink: {target_path}")
        if state == "non_regular":
            fail(f"refusing to overwrite existing non-regular file: {target_path}")
        if state == "untracked":
            fail(f"refusing to overwrite existing file not installed by azero-bar.sh: {target_path}")
        if state == "modified":
            fail(f"refusing to overwrite modified file (does not match installed hash): {target_path}")


def build_cfg_block():
    dev_flag = " --dev" if mode == "dev" else ""
    cfg_obj = {
        "exec": f"{bar_bin}{dev_flag} --bar",
        "return-type": "json",
        "restart-interval": 5,
        "on-click": f"{bar_bin}{dev_flag} --toggle",
    }
    entry = f'  "{module_name}": {json.dumps(cfg_obj, ensure_ascii=False)},'
    return f"{CFG_BEGIN}\n{entry}\n{CFG_END}\n"


def build_css_block_body():
    sel = f"#{css_id}"
    return (
        f"{CSS_BEGIN}\n"
        f"{sel} {{\n"
        f'  font-family: "Symbols Nerd Font";\n'
        f"  font-size: 18px;\n"
        f"  padding: 0 7px;\n"
        f"  margin: 4px 0;\n"
        f"  color: #d8d8d8;\n"
        f"  border-radius: 2px;\n"
        f"}}\n"
        f"{sel}:hover {{ background: #474747; }}\n"
        f"{sel}.connecting, {sel}.reconnecting {{ color: #f2a33a; }}\n"
        f"{sel}.failed {{ color: #e8705f; }}\n"
        f"{sel}.stopped, {sel}.offline {{ color: #9c9c9c; }}\n"
        f"{CSS_END}\n"
    )


def manual_cfg_removal_hint(reason):
    return (
        f"{cfg_path}: {reason}; refusing to modify {cfg_path}. "
        f'Remove by hand: delete "{module_name}" from "modules-right" (or any other modules-* list) '
        f'and delete only the "{module_name}": {{ ... }} entry and {mode} markers '
        f"('{CFG_BEGIN.strip()}' / '{CFG_END.strip()}'), keeping any custom entries you added."
    )


def manual_css_removal_hint(reason):
    return (
        f"{css_path}: {reason}; refusing to modify {css_path}. "
        f"Remove by hand: delete only the #{css_id} rules and {mode} markers "
        f"('{CSS_BEGIN}' / '{CSS_END}'), keeping any custom styles you added."
    )


def check_cfg_module_absent(text, label):
    parsed = parse_jsonc(text, label)
    leftover_lists = [
        k for k, v in parsed.items()
        if k.startswith("modules-") and isinstance(v, list) and module_name in v
    ]
    has_def = module_name in parsed
    if leftover_lists or has_def:
        parts = []
        if leftover_lists:
            lists_s = ", ".join(f'"{k}"' for k in sorted(leftover_lists))
            parts.append(f'remove "{module_name}" from {lists_s}')
        if has_def:
            parts.append(f'remove the "{module_name}" definition')
        fail(
            f"{cfg_path}: uninstall would leave '{module_name}' behind; refusing to modify {cfg_path}. "
            f"Remove by hand in {cfg_path}: {' and '.join(parts)}."
        )


def strip_cfg_edits(text, manifest):
    """Remove only this mode's verified managed edits from waybar config."""
    begin_cnt = text.count(CFG_BEGIN)
    end_cnt = text.count(CFG_END)
    if begin_cnt == 0 and end_cnt == 0:
        return text, 0
    if begin_cnt != 1 or end_cnt != 1:
        fail(manual_cfg_removal_hint(f"has mismatched or duplicate {mode} markers"))

    block_re = re.compile(
        r"^" + re.escape(CFG_BEGIN) + r"\n.*?^" + re.escape(CFG_END) + r"\n",
        re.MULTILINE | re.DOTALL,
    )
    m_block = block_re.search(text)
    if not m_block:
        fail(manual_cfg_removal_hint(f"has malformed {mode} markers"))

    recorded_hash = manifest.get("config_block_sha256")
    actual_hash = sha256_bytes(m_block.group(0).encode("utf-8"))
    if not isinstance(recorded_hash, str) or actual_hash != recorded_hash:
        fail(
            manual_cfg_removal_hint(
                f"managed {mode} block between markers was modified or is not recorded in {MANIFEST}"
            )
        )

    text2 = text[:m_block.start()] + text[m_block.end():]
    count = 1

    # Remove module from single-line modules-right
    mod_token = f'"{module_name}"'
    mr_re = re.compile(r'^([ \t]*"modules-right"[ \t]*:[ \t]*\[)([^\n\]]*)(\][ \t]*,?[ \t]*)$', re.MULTILINE)
    m = mr_re.search(text2)
    if not m:
        return text2, count
    inner = m.group(2)
    new_inner = re.sub(r",\s*" + re.escape(mod_token), "", inner, count=1)
    if new_inner == inner:
        new_inner = re.sub(re.escape(mod_token) + r"\s*,\s*", "", inner, count=1)
    if new_inner == inner:
        new_inner = re.sub(r"\s*" + re.escape(mod_token) + r"\s*", "", inner, count=1)
    if new_inner != inner:
        text2 = text2[:m.start(2)] + new_inner + text2[m.end(2):]
        count += 1
    return text2, count


def apply_cfg_edits(text, manifest):
    parsed = parse_jsonc(text, cfg_path)
    mr = parsed.get("modules-right")
    if not isinstance(mr, list) or not all(isinstance(x, str) for x in mr):
        fail(f"{cfg_path} does not have a string array 'modules-right'; refusing to edit")
    if "custom/net" not in mr:
        fail(f"{cfg_path} does not list 'custom/net' in 'modules-right' (unexpected non-Azero waybar config); refusing to edit")

    has_begin = CFG_BEGIN in text
    has_end = CFG_END in text
    if has_begin != has_end:
        fail(f"{cfg_path} has mismatched {mode} markers; refusing to edit")

    already_managed = has_begin and has_end
    if not already_managed and (module_name in mr or module_name in parsed):
        fail(f"{cfg_path} already defines '{module_name}' without azero-bar.sh markers; refusing to overwrite")

    working = text
    if already_managed:
        working, _ = strip_cfg_edits(working, manifest)
        check_cfg_module_absent(working, f"{cfg_path} (after stripping previous managed block)")

    mr_re = re.compile(r'^([ \t]*"modules-right"[ \t]*:[ \t]*\[)([^\n\]]*)(\][ \t]*,?[ \t]*)$', re.MULTILINE)
    m = mr_re.search(working)
    if not m or '"custom/net"' not in m.group(2):
        fail(f"{cfg_path}: expected single-line 'modules-right' containing '\"custom/net\"'; refusing to edit")
    inner = m.group(2)
    new_inner = inner.replace('"custom/net"', f'"custom/net", "{module_name}"', 1)
    working = working[:m.start(2)] + new_inner + working[m.end(2):]

    net_re = re.compile(r'^[ \t]*"custom/net"[ \t]*:[ \t]*\{[^\n]*\},[ \t]*\n', re.MULTILINE)
    nm = net_re.search(working)
    if not nm:
        fail(f"{cfg_path}: expected single-line '\"custom/net\": {{ ... }},' definition; refusing to edit")
    cfg_block = build_cfg_block()
    working = working[:nm.end()] + cfg_block + working[nm.end():]

    final_parsed = parse_jsonc(working, f"{cfg_path} (proposed)")
    if module_name not in final_parsed.get("modules-right", []) or module_name not in final_parsed:
        fail("internal validation failed: proposed waybar config missing module")
    return working, already_managed, cfg_block


def strip_css_edits(text, manifest):
    """Remove only this mode's verified managed block from style.css, preserving EOF newlines byte-for-byte."""
    begin_cnt = text.count(CSS_BEGIN)
    end_cnt = text.count(CSS_END)
    if begin_cnt == 0 and end_cnt == 0:
        return text, 0
    if begin_cnt != 1 or end_cnt != 1:
        fail(manual_css_removal_hint(f"has mismatched or duplicate {mode} markers"))

    body_re = re.compile(
        re.escape(CSS_BEGIN) + r"\n.*?" + re.escape(CSS_END) + r"\n",
        re.DOTALL,
    )
    m_body = body_re.search(text)
    if not m_body:
        fail(manual_css_removal_hint(f"has malformed {mode} markers"))

    recorded_hash = manifest.get("style_block_sha256")
    actual_hash = sha256_bytes(m_body.group(0).encode("utf-8"))
    if not isinstance(recorded_hash, str) or actual_hash != recorded_hash:
        fail(
            manual_css_removal_hint(
                f"managed {mode} block between markers was modified or is not recorded in {MANIFEST}"
            )
        )

    start = m_body.start()
    end = m_body.end()
    if start > 0 and text[start - 1] == "\n":
        start -= 1
    return text[:start] + text[end:], 1


def apply_css_edits(text, manifest):
    has_begin = CSS_BEGIN in text
    has_end = CSS_END in text
    if has_begin != has_end:
        fail(f"{css_path} has mismatched {mode} markers; refusing to edit")
    already_managed = has_begin and has_end
    if not already_managed and re.search(rf"#{re.escape(css_id)}(?![A-Za-z0-9_-])", text):
        fail(f"{css_path} already styles '#{css_id}' without azero-bar.sh markers; refusing to overwrite")
    working = text
    if already_managed:
        working, _ = strip_css_edits(working, manifest)
    body = build_css_block_body()
    if working == "":
        return body, already_managed, body
    return working + "\n" + body, already_managed, body


if subcmd == "preflight-install":
    check_waybar_not_symlink(require_exist=True)
    manifest = load_manifest(MANIFEST)
    with open(cfg_path, "rb") as fh:
        cfg_bytes = fh.read()
    with open(css_path, "rb") as fh:
        css_bytes = fh.read()
    apply_cfg_edits(cfg_bytes.decode("utf-8"), manifest)
    apply_css_edits(css_bytes.decode("utf-8"), manifest)
    check_install_targets()

elif subcmd == "record-file":
    if len(extra_args) != 2:
        fail("record-file requires KEY PATH")
    key, target_path = extra_args
    if os.path.islink(target_path) or not os.path.isfile(target_path):
        fail(f"cannot record non-regular file: {target_path}")
    digest = sha256_file(target_path)
    manifest = load_manifest(MANIFEST)
    manifest.setdefault("version", 2)
    manifest["mode"] = mode
    files = manifest.setdefault("files", {})
    files[key] = {"path": target_path, "sha256": digest}
    save_manifest(manifest, MANIFEST)

    # Keep shared bar_bin hash synchronized if the other mode also tracks it.
    if key == "bar_bin":
        other_manifest = load_manifest(OTHER_MANIFEST)
        if recorded_entry(other_manifest, "bar_bin", target_path) is not None:
            other_manifest["files"]["bar_bin"]["sha256"] = digest
            save_manifest(other_manifest, OTHER_MANIFEST)

elif subcmd == "install-waybar":
    check_waybar_not_symlink(require_exist=True)
    manifest = load_manifest(MANIFEST)
    with open(cfg_path, "rb") as fh:
        cfg_bytes = fh.read()
    with open(css_path, "rb") as fh:
        css_bytes = fh.read()

    new_cfg_text, cfg_managed, cfg_block = apply_cfg_edits(cfg_bytes.decode("utf-8"), manifest)
    new_css_text, css_managed, css_block = apply_css_edits(css_bytes.decode("utf-8"), manifest)
    new_cfg_bytes = new_cfg_text.encode("utf-8")
    new_css_bytes = new_css_text.encode("utf-8")

    if dry_run:
        print(f"[dry-run] waybar config valid: {cfg_path} ({'update' if cfg_managed else 'add'} {module_name})")
        print(f"[dry-run] waybar style valid:  {css_path} ({'update' if css_managed else 'add'} #{css_id})")
        sys.exit(0)

    os.makedirs(meta_dir, exist_ok=True)
    manifest.setdefault("version", 2)

    # Keep initial safety backups only; never overwrite an existing safety copy
    # and never claim ownership of a pre-existing backup we did not write.
    if not os.path.lexists(CFG_ORIG):
        atomic_write(CFG_ORIG, cfg_bytes)
        manifest["config_orig_sha256"] = sha256_bytes(cfg_bytes)
    if not os.path.lexists(CSS_ORIG):
        atomic_write(CSS_ORIG, css_bytes)
        manifest["style_orig_sha256"] = sha256_bytes(css_bytes)

    if new_cfg_bytes != cfg_bytes:
        atomic_write(cfg_path, new_cfg_bytes)
    if new_css_bytes != css_bytes:
        atomic_write(css_path, new_css_bytes)

    manifest.update({
        "mode": mode,
        "module": module_name,
        "css_id": css_id,
        "config_path": cfg_path,
        "style_path": css_path,
        "config_block_sha256": sha256_bytes(cfg_block.encode("utf-8")),
        "style_block_sha256": sha256_bytes(css_block.encode("utf-8")),
    })
    save_manifest(manifest, MANIFEST)
    print(f"Updated {cfg_path} and {css_path} (safety backup in {meta_dir})")

elif subcmd == "preflight-uninstall":
    check_waybar_not_symlink(require_exist=False)
    manifest = load_manifest(MANIFEST)
    if os.path.isfile(cfg_path):
        with open(cfg_path, "r", encoding="utf-8") as fh:
            cfg_txt = fh.read()
        new_cfg, changes = strip_cfg_edits(cfg_txt, manifest)
        if changes or isinstance(manifest.get("config_block_sha256"), str):
            check_cfg_module_absent(new_cfg, f"{cfg_path} (after uninstall)")
    if os.path.isfile(css_path):
        with open(css_path, "r", encoding="utf-8") as fh:
            css_txt = fh.read()
        new_css, changes = strip_css_edits(css_txt, manifest)
        if changes and (CSS_BEGIN in new_css or CSS_END in new_css):
            fail(manual_css_removal_hint(f"uninstall would leave {mode} markers behind"))

elif subcmd == "check-file":
    if len(extra_args) != 2:
        fail("check-file requires KEY PATH")
    key, target_path = extra_args
    print(inspect_managed_file(key, target_path, for_uninstall=True))

elif subcmd == "uninstall-waybar":
    check_waybar_not_symlink(require_exist=False)
    manifest = load_manifest(MANIFEST)

    def strip_cfg_file():
        if not os.path.isfile(cfg_path):
            return "missing"
        with open(cfg_path, "rb") as fh:
            cur_bytes = fh.read()
        cur_text = cur_bytes.decode("utf-8")
        new_text, changes = strip_cfg_edits(cur_text, manifest)
        if changes or isinstance(manifest.get("config_block_sha256"), str):
            check_cfg_module_absent(new_text, f"{cfg_path} (after uninstall)")
        if changes == 0:
            return f"unchanged ({cfg_path})"
        if dry_run:
            return f"remove managed block ({cfg_path})"
        atomic_write(cfg_path, new_text.encode("utf-8"))
        return f"removed managed block ({cfg_path})"

    def strip_css_file():
        if not os.path.isfile(css_path):
            return "missing"
        with open(css_path, "rb") as fh:
            cur_bytes = fh.read()
        cur_text = cur_bytes.decode("utf-8")
        new_text, changes = strip_css_edits(cur_text, manifest)
        if changes and (CSS_BEGIN in new_text or CSS_END in new_text):
            fail(manual_css_removal_hint(f"uninstall would leave {mode} markers behind"))
        if changes == 0:
            return f"unchanged ({css_path})"
        if dry_run:
            return f"remove managed block ({css_path})"
        atomic_write(css_path, new_text.encode("utf-8"))
        return f"removed managed block ({css_path})"

    r_cfg = strip_cfg_file()
    r_css = strip_css_file()
    prefix = "[dry-run] " if dry_run else ""
    print(f"{prefix}waybar config: {r_cfg}")
    print(f"{prefix}waybar style:  {r_css}")

elif subcmd == "cleanup-meta":
    manifest = load_manifest(MANIFEST)
    for orig, live, hash_key in (
        (CFG_ORIG, cfg_path, "config_orig_sha256"),
        (CSS_ORIG, css_path, "style_orig_sha256"),
    ):
        if not os.path.lexists(orig):
            continue
        expected = manifest.get(hash_key)
        if os.path.islink(orig) or not os.path.isfile(orig):
            print(f"Keeping backup {orig} (not a regular file recorded by this installation)")
        elif not isinstance(expected, str):
            print(f"Keeping backup {orig} (not recorded as owned by this installation)")
        elif sha256_file(orig) != expected:
            print(f"Keeping backup {orig} (modified since it was recorded)")
        elif not os.path.exists(live):
            print(f"Keeping safety backup {orig} ({live} is missing)")
        elif dry_run:
            print(f"[dry-run] remove safety backup {orig}")
        else:
            os.unlink(orig)
    if dry_run:
        if os.path.lexists(MANIFEST):
            print(f"[dry-run] remove {MANIFEST}")
        sys.exit(0)
    if os.path.lexists(MANIFEST):
        os.unlink(MANIFEST)
    for d in (meta_dir, os.path.dirname(meta_dir)):
        try:
            os.rmdir(d)
        except OSError:
            pass

elif subcmd == "status":
    cfg_wired = False
    css_wired = False
    if os.path.isfile(cfg_path) and not os.path.islink(cfg_path):
        with open(cfg_path, "r", encoding="utf-8") as fh:
            txt = fh.read()
        try:
            parsed = json.loads(strip_jsonc(txt))
            cfg_wired = (
                module_name in parsed.get("modules-right", [])
                and module_name in parsed
            )
        except Exception:
            cfg_wired = False
    if os.path.isfile(css_path) and not os.path.islink(css_path):
        with open(css_path, "r", encoding="utf-8") as fh:
            css_wired = CSS_BEGIN in fh.read()
    print(f"waybar config: {'installed' if cfg_wired else 'not installed'} ({cfg_path})")
    print(f"waybar style:  {'installed' if css_wired else 'not installed'} ({css_path})")
    print(f"backup dir:    {'present' if os.path.isdir(meta_dir) else 'absent'} ({meta_dir})")
else:
    fail(f"unknown helper subcommand: {subcmd}")
PY
}

resolve_binary_source() {
    if [ -n "$BINARY_ARG" ]; then
        [ -f "$BINARY_ARG" ] || die "binary not found: $BINARY_ARG"
        [ -x "$BINARY_ARG" ] || die "binary is not executable: $BINARY_ARG"
        printf 'copy:%s\n' "$BINARY_ARG"
        return 0
    fi
    if command -v go >/dev/null 2>&1 && [ -f "$REPO_ROOT/go.mod" ]; then
        printf 'build:%s\n' "$REPO_ROOT"
        return 0
    fi
    local arch goarch candidate
    arch=$(uname -m)
    case "$arch" in
        x86_64|amd64) goarch="amd64" ;;
        aarch64|arm64) goarch="arm64" ;;
        *) goarch="$arch" ;;
    esac
    candidate="$REPO_ROOT/dist/okproxy-linux-$goarch"
    if [ -x "$candidate" ]; then
        printf 'copy:%s\n' "$candidate"
        return 0
    fi
    die "cannot build okproxy (go not found) and no prebuilt binary at $candidate (pass --binary PATH)"
}

TMP_CLEANUP=""
trap 'if [ -n "${TMP_CLEANUP:-}" ]; then rm -f "$TMP_CLEANUP"; fi' EXIT

install_binary() {
    local src="$1"
    local kind=${src%%:*}
    local val=${src#*:}
    if [ "$DRY_RUN" -eq 1 ]; then
        say "[dry-run] install $OKPROXY_BIN ($kind from $val)"
        return 0
    fi
    mkdir -p "$BIN_DIR"
    local tmp
    tmp=$(mktemp "$BIN_DIR/.okproxy.XXXXXX")
    TMP_CLEANUP="$tmp"
    if [ "$kind" = "build" ]; then
        local ver
        ver=$(git -C "$REPO_ROOT" describe --tags --always --dirty 2>/dev/null || echo "dev")
        say "Building okproxy ($ver)..."
        (cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$ver" -o "$tmp" ./cmd/okproxy)
    else
        cp "$val" "$tmp"
    fi
    chmod 0755 "$tmp"
    mv -f "$tmp" "$OKPROXY_BIN"
    TMP_CLEANUP=""
    run_helper record-file okproxy_bin "$OKPROXY_BIN"
    say "Installed $OKPROXY_BIN"
}

install_bar_script() {
    if [ "$DRY_RUN" -eq 1 ]; then
        say "[dry-run] install $BAR_BIN"
        return 0
    fi
    mkdir -p "$BIN_DIR"
    local tmp
    tmp=$(mktemp "$BIN_DIR/.azero-okproxy.XXXXXX")
    TMP_CLEANUP="$tmp"
    cp "$SRC_DIR/azero-okproxy" "$tmp"
    chmod 0755 "$tmp"
    mv -f "$tmp" "$BAR_BIN"
    TMP_CLEANUP=""
    run_helper record-file bar_bin "$BAR_BIN"
    say "Installed $BAR_BIN"
}

install_unit_file() {
    [ -f "$UNIT_SRC" ] || die "missing unit template: $UNIT_SRC"
    local rendered
    rendered=$(python3 - "$UNIT_SRC" "$OKPROXY_BIN" <<'PY'
import re, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    text = fh.read()
print(re.sub(r"%h/\.local/bin/okproxy(?:-dev)?", lambda _m: sys.argv[2], text), end="")
PY
)
    if [ "$DRY_RUN" -eq 1 ]; then
        say "[dry-run] write $UNIT_PATH"
        say "[dry-run] systemctl --user daemon-reload && systemctl --user enable --now $UNIT_NAME"
        return 0
    fi
    mkdir -p "$UNIT_DIR"
    local tmp
    tmp=$(mktemp "$UNIT_DIR/.unit.XXXXXX")
    TMP_CLEANUP="$tmp"
    printf '%s' "$rendered" >"$tmp"
    chmod 0644 "$tmp"
    mv -f "$tmp" "$UNIT_PATH"
    TMP_CLEANUP=""
    run_helper record-file unit "$UNIT_PATH"
    say "Installed $UNIT_PATH"
}

start_unit() {
    if [ "$DRY_RUN" -eq 1 ]; then
        return 0
    fi
    systemctl --user daemon-reload
    systemctl --user enable --now "$UNIT_NAME"
    systemctl --user restart "$UNIT_NAME"
    say "Started $UNIT_NAME"
}

reload_session_waybar() {
    # Only signal waybar instances belonging to this WAYLAND_DISPLAY AND
    # XDG_RUNTIME_DIR so we never touch another session's bar.
    if [ -z "${WAYLAND_DISPLAY:-}" ]; then
        say "WAYLAND_DISPLAY not set; reload waybar when ready."
        return 0
    fi
    local pids=""
    local pid comm env_lines
    for pid in /proc/[0-9]*; do
        pid=${pid#/proc/}
        [ -r "/proc/$pid/comm" ] || continue
        read -r comm <"/proc/$pid/comm" 2>/dev/null || continue
        [ "$comm" = "waybar" ] || continue
        [ -r "/proc/$pid/environ" ] || continue
        env_lines=$(tr '\0' '\n' <"/proc/$pid/environ" 2>/dev/null || true)
        if printf '%s\n' "$env_lines" | grep -Fxq "WAYLAND_DISPLAY=$WAYLAND_DISPLAY" &&
           printf '%s\n' "$env_lines" | grep -Fxq "XDG_RUNTIME_DIR=$XDG_RUNTIME_DIR"; then
            pids="$pids $pid"
        fi
    done
    if [ -z "$pids" ]; then
        say "No waybar running on WAYLAND_DISPLAY=$WAYLAND_DISPLAY ($XDG_RUNTIME_DIR); it will load the module on next start."
        return 0
    fi
    if [ "$DRY_RUN" -eq 1 ]; then
        say "[dry-run] send SIGUSR2 to waybar PID(s):$pids"
        return 0
    fi
    for pid in $pids; do
        kill -USR2 "$pid" 2>/dev/null || true
    done
    say "Reloaded waybar (PID(s):$pids)"
}

remove_owned_file() {
    local key="$1"
    local path="$2"
    local state
    state=$(run_helper check-file "$key" "$path")
    case "$state" in
        owned)
            if [ "$DRY_RUN" -eq 1 ]; then
                say "[dry-run] remove $path"
            else
                rm -f "$path"
                say "Removed $path"
            fi
            ;;
        kept_shared)
            if [ "$DRY_RUN" -eq 1 ]; then
                say "[dry-run] keep $path (still used by $OTHER_MODE)"
            else
                say "Keeping $path (still used by $OTHER_MODE)"
            fi
            ;;
        missing|missing_owned)
            ;;
        modified)
            say "Leaving $path (modified since install; not removing)"
            ;;
        untracked)
            say "Leaving $path (not installed by azero-bar.sh; not removing)"
            ;;
        symlink)
            say "Leaving $path (symlink not installed by azero-bar.sh; not removing)"
            ;;
        non_regular)
            say "Leaving $path (non-regular file not installed by azero-bar.sh; not removing)"
            ;;
    esac
}

do_install() {
    [ -f "$SRC_DIR/azero-okproxy" ] || die "missing source file: $SRC_DIR/azero-okproxy"
    [ -f "$UNIT_SRC" ] || die "missing unit template: $UNIT_SRC"
    local bin_src
    bin_src=$(resolve_binary_source)

    # Validate waybar config/style (including symlink refusal) and target file
    # ownership BEFORE building or modifying anything on disk.
    run_helper preflight-install

    if [ "$DRY_RUN" -eq 1 ]; then
        run_helper install-waybar
        install_binary "$bin_src"
        install_bar_script
        install_unit_file
        reload_session_waybar
        return 0
    fi

    install_binary "$bin_src"
    install_bar_script
    install_unit_file
    start_unit
    run_helper install-waybar
    reload_session_waybar
}

do_uninstall() {
    # Refuse symlinks or malformed markers in waybar files BEFORE changing anything.
    run_helper preflight-uninstall

    local unit_state
    unit_state=$(run_helper check-file unit "$UNIT_PATH")
    case "$unit_state" in
        owned|missing_owned)
            if [ "$DRY_RUN" -eq 1 ]; then
                say "[dry-run] stop/disable $UNIT_NAME and remove $UNIT_PATH"
            else
                command -v systemctl >/dev/null 2>&1 || die "systemctl not found; cannot stop $UNIT_NAME (leaving installed files and manifest intact)"
                local sc_out=""
                if sc_out=$(systemctl --user disable --now "$UNIT_NAME" 2>&1); then
                    [ -n "$sc_out" ] && say "$sc_out"
                else
                    local show_out="" load_state="" active_state=""
                    if show_out=$(systemctl --user show -p LoadState -p ActiveState -p UnitFileState "$UNIT_NAME" 2>/dev/null); then
                        load_state=$(printf '%s\n' "$show_out" | sed -n 's/^LoadState=//p' | head -n1)
                        active_state=$(printf '%s\n' "$show_out" | sed -n 's/^ActiveState=//p' | head -n1)
                    fi
                    if [ "$load_state" = "not-found" ] && [ "$active_state" = "inactive" ]; then
                        say "Unit $UNIT_NAME is already absent and inactive."
                    else
                        if [ -n "$sc_out" ]; then
                            printf '%s\n' "$sc_out" >&2
                        fi
                        die "failed to stop/disable $UNIT_NAME; leaving installed files and manifest intact so you can retry"
                    fi
                fi
                if [ "$unit_state" = "owned" ]; then
                    rm -f "$UNIT_PATH"
                    say "Removed $UNIT_PATH"
                fi
                systemctl --user daemon-reload || say "Warning: systemctl --user daemon-reload failed"
            fi
            ;;
        missing)
            ;;
        modified)
            say "Leaving $UNIT_PATH (modified since install; not stopping or removing)"
            ;;
        untracked)
            say "Leaving $UNIT_PATH (not installed by azero-bar.sh; not stopping or removing)"
            ;;
        symlink)
            say "Leaving $UNIT_PATH (symlink not installed by azero-bar.sh; not stopping or removing)"
            ;;
        non_regular)
            say "Leaving $UNIT_PATH (non-regular file not installed by azero-bar.sh; not stopping or removing)"
            ;;
    esac

    run_helper uninstall-waybar
    remove_owned_file okproxy_bin "$OKPROXY_BIN"
    remove_owned_file bar_bin "$BAR_BIN"

    run_helper cleanup-meta
    if [ "$DRY_RUN" -eq 1 ]; then
        reload_session_waybar
        return 0
    fi
    reload_session_waybar
    say "Uninstalled OkProxy Azero bar ($MODE). User state in $STATE_DIR_APP was left untouched."
}

do_status() {
    say "Mode:          $MODE"
    say "okproxy bin:   $( [ -x "$OKPROXY_BIN" ] && echo "installed ($OKPROXY_BIN)" || echo "not installed ($OKPROXY_BIN)" )"
    say "bar script:    $( [ -x "$BAR_BIN" ] && echo "installed ($BAR_BIN)" || echo "not installed ($BAR_BIN)" )"
    say "unit file:     $( [ -f "$UNIT_PATH" ] && echo "installed ($UNIT_PATH)" || echo "not installed ($UNIT_PATH)" )"
    if command -v systemctl >/dev/null 2>&1; then
        local ustate
        ustate=$(systemctl --user is-active "$UNIT_NAME" 2>/dev/null || true)
        say "unit active:   ${ustate:-inactive}"
    fi
    say "menu socket:   $( [ -S "$SOCK_PATH" ] && echo "listening ($SOCK_PATH)" || echo "absent ($SOCK_PATH)" )"
    run_helper status
}

case "$ACTION" in
    install) do_install ;;
    uninstall) do_uninstall ;;
    status) do_status ;;
esac
