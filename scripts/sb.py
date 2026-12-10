#!/usr/bin/env python3
"""shared-brain: identity, per-area permissions and a signed audit trail for a
Claude OS workspace shared by more than one person over GitHub, Drive or Dropbox.

Single-file brain. Called by the four hooks and by the /shared-brain commands.
Python 3 stdlib only. See ../SKILL.md and ../references/security-model.md.
"""

import fnmatch
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import time
import unicodedata
from datetime import datetime, timezone
from pathlib import Path

VISITOR_ROLE = "visitor"
VISITOR_AREAS = ["core"]
SIGN_NAMESPACE = "shared-brain"
ALLOWED_SIGNER_ID = "admin"


# ---------------------------------------------------------------------------
# project root / paths
# ---------------------------------------------------------------------------

def project_root() -> Path:
    env = os.environ.get("CLAUDE_PROJECT_DIR")
    if env:
        return Path(env).resolve()
    p = Path.cwd()
    for candidate in [p, *p.parents]:
        if (candidate / "CLAUDE.md").exists():
            return candidate
    return p


ROOT = project_root()
TEAM = ROOT / "team"
HOME_SB = Path.home() / ".shared-brain"
ME_FILE = HOME_SB / "me.json"
KEY_FILE = HOME_SB / "key"
PUB_FILE = HOME_SB / "key.pub"
DENY_MANAGED_FILE = HOME_SB / "deny-managed.json"
CLAUDE_USER_SETTINGS = Path.home() / ".claude" / "settings.json"

MEMBERS = TEAM / "members.json"
ROLES = TEAM / "roles.json"
AREAS = TEAM / "areas.json"
BINDINGS = TEAM / "bindings.json"
ALLOWED_SIGNERS = TEAM / "allowed_signers"
ACTIVITY = TEAM / "activity"
LOCKDOWN_STATE = ROOT / ".claude" / "state" / "shared-brain-lockdown"


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------

def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def today() -> str:
    return datetime.now().strftime("%Y-%m-%d")


# ---------------------------------------------------------------------------
# transport: how the shared folder reaches the other people
# ---------------------------------------------------------------------------

TRANSPORTS = ("github", "drive", "dropbox")
CLOUD_MARKERS = ("/Library/CloudStorage/", "/Dropbox/", "/Google Drive/",
                 "/My Drive/", "/Mobile Documents/")


def in_cloud_folder(path: Path) -> bool:
    s = str(path) + "/"
    return any(m in s for m in CLOUD_MARKERS)


def autosync_wired() -> bool:
    settings = ROOT / ".claude" / "settings.json"
    try:
        return "git-autosync" in settings.read_text()
    except OSError:
        return False


def git_out(*args) -> str:
    try:
        r = subprocess.run(["git", "-C", str(ROOT), *args],
                           capture_output=True, text=True, timeout=10)
        return r.stdout.strip() if r.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def transport_problems(transport) -> list:
    """Plain-language problems with how this folder is shared. Empty = fine."""
    probs = []
    has_git = (ROOT / ".git").exists()
    if transport == "github":
        if in_cloud_folder(ROOT):
            probs.append("This folder sits inside Drive/Dropbox/iCloud. A git repo there "
                         "gets corrupted. Move it to a plain folder (e.g. ~/code/) first.")
        if not has_git:
            probs.append("No git repository here yet. Run the GitHub setup in SKILL.md.")
        elif not git_out("remote", "get-url", "origin"):
            probs.append("No GitHub remote (origin). Create the private repo and push.")
        if not autosync_wired():
            probs.append("git-autosync is not installed, so nobody's changes reach "
                         "GitHub on their own. Install it (SKILL.md, GitHub step 4).")
    elif transport in ("drive", "dropbox"):
        if has_git:
            probs.append(f"This folder is a git repo AND synced by {transport}. "
                         "Pick one: the sync client corrupts .git over time.")
        if not in_cloud_folder(ROOT):
            probs.append(f"This folder does not look like it lives in {transport}. "
                         "Other people only get it if it is inside the synced folder.")
    else:
        probs.append("No transport chosen yet. Run: sb.py transport github|drive|dropbox")
    return probs


def run(cmd, input_bytes=None, timeout=10):
    try:
        r = subprocess.run(cmd, input=input_bytes if input_bytes is not None else b"",
                            capture_output=True, timeout=timeout)
        return r.returncode, r.stdout, r.stderr
    except FileNotFoundError:
        return 127, b"", b"command not found: " + cmd[0].encode()
    except subprocess.TimeoutExpired:
        return 124, b"", b"timed out: " + b" ".join(a.encode() for a in cmd)


def slugify(name: str) -> str:
    norm = unicodedata.normalize("NFKD", name)
    ascii_name = norm.encode("ascii", "ignore").decode("ascii")
    slug = re.sub(r"[^a-z0-9]+", "-", ascii_name.lower()).strip("-")
    return slug or "member"


def unique_id(base: str, existing: list) -> str:
    if base not in existing:
        return base
    i = 2
    while f"{base}-{i}" in existing:
        i += 1
    return f"{base}-{i}"


def load_json(path: Path, default=None):
    if not path.exists():
        return default
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def save_json_plain(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False, sort_keys=False)
        f.write("\n")


def team_mode_on() -> bool:
    return TEAM.exists() and MEMBERS.exists()


def is_admin_machine() -> bool:
    return KEY_FILE.exists() and PUB_FILE.exists()


# ---------------------------------------------------------------------------
# fingerprint
# ---------------------------------------------------------------------------

def fingerprint() -> str:
    user = os.environ.get("USER", "")
    host = ""
    rc, out, _ = run(["scutil", "--get", "ComputerName"])
    if rc == 0:
        host = out.decode(errors="ignore").strip()
    if not host:
        host = platform.node()

    uuid = ""
    rc, out, _ = run(["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"])
    if rc == 0:
        m = re.search(r'"IOPlatformUUID"\s*=\s*"([^"]+)"', out.decode(errors="ignore"))
        if m:
            uuid = m.group(1)
    if not uuid:
        try:
            import uuid as uuid_mod
            uuid = str(uuid_mod.getnode())
        except Exception:
            uuid = ""

    raw = f"{user}|{host}|{uuid}"
    return "sha256:" + hashlib.sha256(raw.encode()).hexdigest()


# ---------------------------------------------------------------------------
# signing (ssh-keygen -Y sign/verify)
# ---------------------------------------------------------------------------

def sign_file(path: Path) -> bool:
    """Sign path with the admin key. Only works on the admin machine."""
    if not is_admin_machine():
        return False
    sig = path.with_suffix(path.suffix + ".sig")
    if sig.exists():
        sig.unlink()  # ssh-keygen -Y sign prompts "Overwrite?" on stdin otherwise, and hangs
    rc, _out, err = run(["ssh-keygen", "-Y", "sign", "-f", str(KEY_FILE),
                          "-n", SIGN_NAMESPACE, str(path)])
    if rc != 0:
        sys.stderr.write(err.decode(errors="ignore"))
        return False
    return True


def verify_file(path: Path) -> bool:
    sig = path.with_suffix(path.suffix + ".sig")
    if not path.exists() or not sig.exists() or not ALLOWED_SIGNERS.exists():
        return False
    with open(path, "rb") as f:
        data = f.read()
    rc, _out, _err = run(
        ["ssh-keygen", "-Y", "verify", "-f", str(ALLOWED_SIGNERS),
         "-I", ALLOWED_SIGNER_ID, "-n", SIGN_NAMESPACE, "-s", str(sig)],
        input_bytes=data,
    )
    return rc == 0


def verify_all() -> dict:
    return {
        "members.json": verify_file(MEMBERS),
        "roles.json": verify_file(ROLES),
        "areas.json": verify_file(AREAS),
    }


# Drive and Dropbox sync a file and its .sig separately. For a few seconds (or
# minutes, on a slow link) a guest can hold the admin's new members.json next
# to the old signature. That is a sync in progress, not tampering. Within this
# window a failed check blocks file tools exactly like a lockdown, but says
# "syncing", re-checks on every tool call, and logs no tamper.
SYNC_GRACE_S = int(os.environ.get("SHARED_BRAIN_SYNC_GRACE_S", "300"))
SYNC_RETRIES = int(os.environ.get("SHARED_BRAIN_SYNC_RETRIES", "4"))
SYNC_RETRY_SLEEP_S = float(os.environ.get("SHARED_BRAIN_SYNC_RETRY_SLEEP_S", "2"))

def _team_path(name: str) -> Path:
    return {"members.json": MEMBERS, "roles.json": ROLES, "areas.json": AREAS}[name]


def last_touched(name: str) -> float:
    """Latest change time of a team file or its signature. ctime too, because a
    sync client may keep the sender's mtime on a file it just wrote."""
    t = 0.0
    path = _team_path(name)
    for f in (path, path.with_suffix(path.suffix + ".sig")):
        try:
            st = f.stat()
            t = max(t, st.st_mtime, st.st_ctime)
        except OSError:
            pass
    return t


def recently_synced(failed) -> bool:
    now = time.time()
    return all(now - last_touched(n) < SYNC_GRACE_S for n in failed)


def verify_settled() -> tuple:
    """(checks, state). state: 'ok', 'syncing' (failed, but the files just
    changed: give the sync time) or 'tampered'. Retries a few times first,
    so a pair that lands seconds apart never shows up at all."""
    checks = verify_all()
    for _ in range(SYNC_RETRIES):
        failed = [k for k, v in checks.items() if not v]
        if not failed or not recently_synced(failed):
            break
        time.sleep(SYNC_RETRY_SLEEP_S)
        checks = verify_all()
    failed = [k for k, v in checks.items() if not v]
    if not failed:
        return checks, "ok"
    return checks, ("syncing" if recently_synced(failed) else "tampered")


def save_json_signed(path: Path, data) -> bool:
    """Write + sign. Refuses (returns False, does not write) if not admin machine."""
    if not is_admin_machine():
        sys.stderr.write("shared-brain: only the admin machine can write team files.\n")
        return False
    save_json_plain(path, data)
    ok = sign_file(path)
    if not ok:
        sys.stderr.write(f"shared-brain: wrote {path.name} but signing failed.\n")
    return ok


def create_admin_keys() -> None:
    HOME_SB.mkdir(parents=True, exist_ok=True)
    os.chmod(HOME_SB, 0o700)
    if KEY_FILE.exists():
        return
    run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "shared-brain-admin",
         "-f", str(KEY_FILE)])
    os.chmod(KEY_FILE, 0o600)


def write_allowed_signers() -> None:
    pub = PUB_FILE.read_text().strip()
    ALLOWED_SIGNERS.write_text(f"{ALLOWED_SIGNER_ID} {pub}\n")


# ---------------------------------------------------------------------------
# members / bindings
# ---------------------------------------------------------------------------

def load_members() -> dict:
    return load_json(MEMBERS, {"version": 1, "members": [], "default_role": "guest", "pending": []})


def load_bindings() -> dict:
    return load_json(BINDINGS, {"bindings": {}, "pending": []})


def save_bindings(data: dict) -> None:
    save_json_plain(BINDINGS, data)


def find_member_by_fingerprint(fp: str):
    members = load_members()
    for m in members.get("members", []):
        if fp in m.get("fingerprints", []):
            return m
    bindings = load_bindings()
    b = bindings.get("bindings", {}).get(fp)
    if b:
        for m in members.get("members", []):
            if m.get("id") == b.get("member"):
                return m
    return None


def find_member_by_name(name: str):
    key = slugify(name)
    members = load_members()
    for m in members.get("members", []):
        if slugify(m.get("name", "")) == key or m.get("id") == key:
            return m
    return None


def find_member_by_id(member_id: str):
    members = load_members()
    for m in members.get("members", []):
        if m.get("id") == member_id:
            return m
    return None


def current_member():
    """Returns (member_dict_or_None, status) where status is one of
    'known', 'empty', 'unknown', 'visitor'."""
    if not team_mode_on():
        return None, "off"
    members = load_members().get("members", [])
    if not members:
        return None, "empty"
    fp = fingerprint()
    m = find_member_by_fingerprint(fp)
    if m and m.get("active", True):
        return m, "known"
    bindings = load_bindings()
    if fp in {p.get("fingerprint") for p in bindings.get("pending", [])}:
        return None, "visitor"
    return None, "unknown"


def areas_for(member: dict) -> list:
    roles = load_json(ROLES, {"roles": {}}).get("roles", {})
    role = member.get("role", VISITOR_ROLE)
    areas_list = roles.get(role, VISITOR_AREAS)
    if areas_list == ["all"]:
        return list(load_json(AREAS, {"areas": {}}).get("areas", {}).keys())
    return areas_list


def role_areas(role: str) -> list:
    if role == VISITOR_ROLE:
        return VISITOR_AREAS
    roles = load_json(ROLES, {"roles": {}}).get("roles", {})
    areas_list = roles.get(role, [])
    if areas_list == ["all"]:
        return list(load_json(AREAS, {"areas": {}}).get("areas", {}).keys())
    return areas_list


def allowed(member_or_role, area: str) -> bool:
    if isinstance(member_or_role, dict):
        member_areas = areas_for(member_or_role)
    else:
        member_areas = role_areas(member_or_role)
    return area in member_areas


# ---------------------------------------------------------------------------
# areas: path -> area name
# ---------------------------------------------------------------------------

def rel(path_str: str):
    """Absolute or relative path -> path relative to ROOT (posix, no leading
    slash), or None if outside root and outside every external area root."""
    # realpath, not just normpath: ROOT is resolve()d, and a Drive/Dropbox
    # mount can put the project behind a symlink. Comparing an unresolved
    # path against a resolved ROOT silently fails to match, and a path the
    # gate does not recognise is treated as unrestricted (fails open).
    try:
        p = Path(path_str)
        if not p.is_absolute():
            p = ROOT / p
        p = Path(os.path.realpath(str(p)))
    except Exception:
        return None
    try:
        r = p.relative_to(ROOT)
        return r.as_posix()
    except ValueError:
        pass
    areas_doc = load_json(AREAS, {"areas": {}, "external": {}})
    for area_name, ext_root in areas_doc.get("external", {}).items():
        ext = Path(os.path.realpath(os.path.expanduser(ext_root)))
        try:
            r = p.relative_to(ext)
            return f"__external__/{area_name}/{r.as_posix()}"
        except ValueError:
            continue
    return None


def _area_patterns():
    doc = load_json(AREAS, {"areas": {}})
    pats = []
    for area_name, spec in doc.get("areas", {}).items():
        for pattern in spec.get("paths", []):
            pats.append((pattern, area_name))
    pats.sort(key=lambda t: len(t[0]), reverse=True)
    return pats


def area_of(relpath: str):
    if relpath.startswith("__external__/"):
        return relpath.split("/", 2)[1]
    for pattern, area_name in _area_patterns():
        if pattern.endswith("/"):
            if relpath == pattern.rstrip("/") or relpath.startswith(pattern):
                return area_name
        else:
            if fnmatch.fnmatch(relpath, pattern) or relpath == pattern:
                return area_name
    return None


# ---------------------------------------------------------------------------
# activity log
# ---------------------------------------------------------------------------

def log_activity(member_id: str, entry: dict) -> None:
    entry = {"ts": now_iso(), "member": member_id, **entry}
    day_dir = ACTIVITY / member_id
    day_dir.mkdir(parents=True, exist_ok=True)
    day_file = day_dir / f"{today()}.jsonl"
    with open(day_file, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")


# ---------------------------------------------------------------------------
# me.json cache
# ---------------------------------------------------------------------------

def save_me(member_id: str, fp: str) -> None:
    HOME_SB.mkdir(parents=True, exist_ok=True)
    save_json_plain(ME_FILE, {"member": member_id, "fingerprint": fp, "project": str(ROOT)})


def load_me():
    data = load_json(ME_FILE)
    if not data or data.get("project") != str(ROOT):
        return None
    return data


# ---------------------------------------------------------------------------
# commands
# ---------------------------------------------------------------------------

def cmd_init(args):
    if TEAM.exists():
        print("shared-brain: team/ already exists. Nothing to do.")
        return 1
    name = args.name
    if not name:
        print("usage: sb.py init --name \"Your Name\"")
        return 2

    create_admin_keys()
    TEAM.mkdir(parents=True, exist_ok=True)
    ACTIVITY.mkdir(parents=True, exist_ok=True)
    write_allowed_signers()

    (TEAM / "README.md").write_text(
        "# team/\n\n"
        "The shared brain's rulebook: who is on the team, what areas they work in, "
        "and what everyone did.\n"
        "Do not edit these files by hand. They are sealed; a hand edit breaks the "
        "seal and locks the workspace until the admin re-signs. Use /shared-brain "
        "commands in Claude instead.\n"
    )

    default_areas_src = Path(__file__).parent.parent / "references" / "areas-default.json"
    default_areas = load_json(default_areas_src, {"areas": {}, "external": {}})
    filtered = {"areas": {}, "external": {}}
    for area_name, spec in default_areas.get("areas", {}).items():
        keep = []
        for pattern in spec.get("paths", []):
            if "*" in pattern:
                keep.append(pattern)
                continue
            check = pattern.rstrip("/")
            if (ROOT / check).exists():
                keep.append(pattern)
        if keep:
            filtered["areas"][area_name] = {"paths": keep}
    save_json_plain(AREAS, {"version": 1, **filtered})

    save_json_plain(ROLES, {
        "version": 1,
        "roles": {
            "admin": ["all"],
            "guest": ["core", "content"],
            "marketer": ["core", "marketing", "content"],
        },
    })

    member_id = slugify(name)
    fp = fingerprint()
    save_json_plain(MEMBERS, {
        "version": 1,
        "members": [{
            "id": member_id,
            "name": name,
            "role": "admin",
            "fingerprints": [fp],
            "added": today(),
            "added_by": "init",
            "active": True,
        }],
        "default_role": "guest",
        "pending": [],
        "transport": args.transport,
    })

    for f in (AREAS, ROLES, MEMBERS):
        sign_file(f)

    save_me(member_id, fp)

    print(f"Shared brain created. You are admin ({member_id}).")
    print(f"Private key: {KEY_FILE}. Back it up: without it nobody can change roles.")
    print('Next: /shared-brain add "<name>" to invite someone.')
    return 0


def cmd_identify(args):
    name = args.name
    if not name:
        print("usage: sb.py identify --name \"Their Name\"")
        return 2
    if not team_mode_on():
        print("shared-brain: team mode is not on in this project.")
        return 1

    fp = fingerprint()
    existing = find_member_by_name(name)
    if existing and existing.get("active", True) and not existing.get("fingerprints"):
        bindings = load_bindings()
        bindings["bindings"][fp] = {"member": existing["id"], "bound": now_iso()}
        save_bindings(bindings)
        save_me(existing["id"], fp)
        role = existing.get("role", "guest")
        areas_list = role_areas(role)
        print(f"Welcome {existing['name']}. Role: {role}. Areas: {', '.join(areas_list)}.")
        return 0

    bindings = load_bindings()
    pending = bindings.setdefault("pending", [])
    if not any(p.get("fingerprint") == fp for p in pending):
        pending.append({"fingerprint": fp, "claimed_name": name, "first_seen": now_iso()})
    save_bindings(bindings)
    members = load_members()
    admin = next((m for m in members["members"] if m.get("role") == "admin"), None)
    admin_name = admin["name"] if admin else "the admin"
    print(f"Thanks {name}. You are not on the team list yet. {admin_name} has to add "
          f"you with /shared-brain add. Until then you can read core files only.")
    return 0


def cmd_status(args):
    if not team_mode_on():
        print("shared-brain: team mode is not on. Run /shared-brain init to start.")
        return 0

    checks = verify_all()
    member, status = current_member()

    print(f"Project: {ROOT}")
    print("Signatures: " + ", ".join(f"{k} {'OK' if v else 'FAILED'}" for k, v in checks.items()))
    if not all(checks.values()):
        failed = [k for k, v in checks.items() if not v]
        if recently_synced(failed):
            print("SYNCING: a team file and its seal do not match yet; they changed in the "
                  "last few minutes, so Drive/Dropbox is probably still bringing them in.")
        else:
            print("LOCKDOWN: one or more team files failed verification.")

    if status == "known":
        role = member.get("role")
        areas_list = areas_for(member)
        all_areas = list(load_json(AREAS, {"areas": {}}).get("areas", {}).keys())
        closed = [a for a in all_areas if a not in areas_list]
        print(f"You are {member['name']} ({member['id']}), role {role}.")
        print(f"Open: {', '.join(areas_list) or '(none)'}")
        print(f"Closed: {', '.join(closed) or '(none)'}")
    else:
        print(f"You are not identified yet (status: {status}).")

    members = load_members()
    print("\nMembers:")
    for m in members.get("members", []):
        n_machines = len(m.get("fingerprints", []))
        active = "active" if m.get("active", True) else "removed"
        print(f"  {m['id']:<12} {m['name']:<20} {m.get('role'):<10} "
              f"{n_machines} machine(s)  {active}")

    bindings = load_bindings()
    pending = bindings.get("pending", [])
    if pending:
        print("\nPending machines:")
        for p in pending:
            short = p["fingerprint"].split(":")[-1][:12]
            print(f"  {short}...  claims to be \"{p['claimed_name']}\"  first seen {p['first_seen']}")

    ext = load_json(AREAS, {"external": {}}).get("external", {})
    if ext:
        print("\nExternal (hardened) areas:")
        for area_name, path in ext.items():
            print(f"  {area_name} -> {path}")
    return 0


def _require_admin(action: str) -> bool:
    member, status = current_member()
    if status != "known" or member.get("role") != "admin":
        print(f"shared-brain: only the admin can run '{action}'.")
        return False
    if not is_admin_machine():
        print("shared-brain: this machine does not hold the admin key, cannot sign.")
        return False
    return True


def cmd_add(args):
    if not _require_admin("add"):
        return 1
    name = args.name
    role = args.role or load_members().get("default_role", "guest")
    roles_doc = load_json(ROLES, {"roles": {}}).get("roles", {})
    if role not in roles_doc:
        print(f"shared-brain: unknown role '{role}'. Known: {', '.join(roles_doc)}")
        return 2

    members = load_members()
    ids = [m["id"] for m in members["members"]]
    member_id = unique_id(slugify(name), ids)

    new_member = {
        "id": member_id, "name": name, "role": role, "fingerprints": [],
        "added": today(), "added_by": current_member()[0]["id"], "active": True,
    }

    bindings = load_bindings()
    pending = bindings.get("pending", [])
    match = next((p for p in pending if slugify(p["claimed_name"]) == slugify(name)), None)
    if match:
        new_member["fingerprints"].append(match["fingerprint"])
        bindings["pending"] = [p for p in pending if p is not match]
        save_bindings(bindings)

    members["members"].append(new_member)
    if not save_json_signed(MEMBERS, members):
        return 1

    print(f"Added {name} as {role}.")
    print(invite_text(name, members.get("transport")))
    return 0


def invite_text(name: str, transport) -> str:
    ask = f"when it asks your name answer exactly: {name}"
    if transport == "github":
        url = git_out("remote", "get-url", "origin") or "<the GitHub repo URL>"
        return ("First, on GitHub: Settings > Collaborators > Add people, and add "
                "their GitHub username (they accept the email invite).\n"
                "Then send them this:\n"
                f'"Accept the GitHub invite. In Terminal run: '
                f'git clone {url} ~/code/{ROOT.name} && cd ~/code/{ROOT.name} && claude '
                f'- and {ask}"')
    where = {"drive": "Google Drive", "dropbox": "Dropbox"}.get(transport, "Drive or Dropbox")
    return (f"Share the folder with them in {where} first. Then send them this:\n"
            f'"Open the shared folder, run `claude`, and {ask}"')


def cmd_role(args):
    if not _require_admin("role"):
        return 1
    member_id, new_role = args.member_id, args.role
    roles_doc = load_json(ROLES, {"roles": {}}).get("roles", {})
    if new_role not in roles_doc:
        print(f"shared-brain: unknown role '{new_role}'. Known: {', '.join(roles_doc)}")
        return 2
    members = load_members()
    m = next((x for x in members["members"] if x["id"] == member_id), None)
    if not m:
        print(f"shared-brain: no member '{member_id}'.")
        return 2
    old_role = m.get("role")
    m["role"] = new_role
    if not save_json_signed(MEMBERS, members):
        return 1
    admin = current_member()[0]
    log_activity(admin["id"], {"tool": "role", "path": member_id,
                                "result": f"{old_role}->{new_role}"})
    print(f"Done. {member_id} is now {new_role}. Takes effect on their next session.")
    return 0


def cmd_remove(args):
    if not _require_admin("remove"):
        return 1
    member_id = args.member_id
    members = load_members()
    m = next((x for x in members["members"] if x["id"] == member_id), None)
    if not m:
        print(f"shared-brain: no member '{member_id}'.")
        return 2
    active_admins = [x for x in members["members"]
                      if x.get("role") == "admin" and x.get("active", True)]
    if m.get("role") == "admin" and len(active_admins) <= 1:
        print("shared-brain: cannot remove the last admin.")
        return 2
    m["active"] = False
    if not save_json_signed(MEMBERS, members):
        return 1
    print(f"Removed {member_id}. History is kept.")
    return 0


def _parse_window(s: str):
    m = re.match(r"^(\d+)([dhw])$", s or "7d")
    if not m:
        return 7 * 86400
    n, unit = int(m.group(1)), m.group(2)
    return n * {"h": 3600, "d": 86400, "w": 7 * 86400}[unit]


def cmd_log(args):
    member, status = current_member()
    if status != "known" or member.get("role") != "admin":
        print("shared-brain: only the admin can run 'log'.")
        return 1

    window_secs = _parse_window(args.window)
    cutoff = datetime.now().timestamp() - window_secs

    targets = [args.member_id] if args.member_id != "all" else \
        [m["id"] for m in load_members()["members"]]

    for mid in targets:
        print(f"\n{mid}, last {args.window or '7d'}")
        mdir = ACTIVITY / mid
        if not mdir.exists():
            print("  (no activity)")
            continue
        for day_file in sorted(mdir.glob("*.jsonl")):
            lines = [json.loads(l) for l in day_file.read_text().splitlines() if l.strip()]
            lines = [l for l in lines
                     if datetime.fromisoformat(l["ts"].replace("Z", "+00:00")).timestamp() >= cutoff]
            if args.denied:
                lines = [l for l in lines if l.get("result") == "denied"]
            if not lines:
                continue
            print(f"  {day_file.stem}:")
            for l in lines:
                tag = "DENIED " if l.get("result") == "denied" else ""
                path = l.get("path", "")
                print(f"    {tag}{l.get('tool',''):<10} {path}")
    return 0


def cmd_areas(args):
    doc = load_json(AREAS, {"areas": {}, "external": {}})
    for name, spec in doc.get("areas", {}).items():
        print(f"{name}:")
        for p in spec.get("paths", []):
            print(f"  {p}")
    return 0


def _settings_merge_deny(deny_list_new: list) -> None:
    settings = load_json(CLAUDE_USER_SETTINGS, {})
    prev = load_json(DENY_MANAGED_FILE, [])
    perms = settings.setdefault("permissions", {})
    current_deny = perms.get("deny", [])
    current_deny = [d for d in current_deny if d not in prev]
    current_deny.extend(deny_list_new)
    perms["deny"] = current_deny
    save_json_plain(CLAUDE_USER_SETTINGS, settings)
    save_json_plain(DENY_MANAGED_FILE, deny_list_new)


def _settings_add_dir(path: str) -> None:
    settings = load_json(CLAUDE_USER_SETTINGS, {})
    perms = settings.setdefault("permissions", {})
    dirs = perms.setdefault("additionalDirectories", [])
    if path not in dirs:
        dirs.append(path)
    save_json_plain(CLAUDE_USER_SETTINGS, settings)


def write_machine_deny_rules(member: dict) -> None:
    closed_paths = []
    all_areas = load_json(AREAS, {"areas": {}}).get("areas", {})
    open_areas = set(areas_for(member))
    for area_name, spec in all_areas.items():
        if area_name in open_areas:
            continue
        for pattern in spec.get("paths", []):
            if pattern.endswith("/"):
                base = (ROOT / pattern.rstrip("/")).resolve()
                closed_paths.append(f"Read({base}/**)")
                closed_paths.append(f"Edit({base}/**)")
            else:
                base = (ROOT / pattern).resolve()
                closed_paths.append(f"Read({base})")
                closed_paths.append(f"Edit({base})")
    _settings_merge_deny(closed_paths)


def cmd_harden(args):
    if not _require_admin("harden"):
        return 1
    area = args.area
    doc = load_json(AREAS, {"areas": {}, "external": {}})
    if area not in doc.get("areas", {}):
        print(f"shared-brain: unknown area '{area}'.")
        return 2
    dest_root = Path.home() / "SharedBrain-private" / ROOT.name / area
    paths = doc["areas"][area].get("paths", [])
    existing = [p for p in paths if "*" not in p and (ROOT / p.rstrip("/")).exists()]

    print(f"Plan: move {len(existing)} path(s) from '{area}' into {dest_root}")
    for p in existing:
        print(f"  {p}")
    if not args.yes:
        print("Re-run with --yes to execute.")
        return 0

    dest_root.mkdir(parents=True, exist_ok=True)
    for p in existing:
        src = ROOT / p.rstrip("/")
        dst = dest_root / p.rstrip("/")
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(src), str(dst))
        stub = ROOT / (p.rstrip("/") + ".moved.md")
        stub.parent.mkdir(parents=True, exist_ok=True)
        member = current_member()[0]
        stub.write_text(
            f"Moved to the private folder by shared-brain on {today()}. "
            f"Ask {member['name']}.\n"
        )

    doc.setdefault("external", {})[area] = str(dest_root)
    if not save_json_signed(AREAS, doc):
        return 1
    _settings_add_dir(str(dest_root))
    if (ROOT / ".git").exists():
        _gitignore_add([p.rstrip("/") for p in existing])
        pushed = [p for p in existing if git_out("log", "--all", "--format=%h", "-1", "--", p.rstrip("/"))]
        if pushed:
            print("WARNING: git history already holds these paths: " + ", ".join(pushed))
            print("Anyone who cloned the repo can still read the old versions there.")
            print("Moving them out stops new versions; it does not erase what was pushed.")
    print(f"{area} now lives in {dest_root}. It is not in the shared folder any more.")
    print("Your Claude reads it because this machine has it in additionalDirectories.")
    print("Other machines never see it.")
    print(f"Undo: /shared-brain soften {area}")
    return 0


def _gitignore_add(paths) -> None:
    gi = ROOT / ".gitignore"
    lines = gi.read_text().splitlines() if gi.exists() else []
    added = [f"/{p}" for p in paths if f"/{p}" not in lines]
    if added:
        lines += ["# shared-brain: hardened areas, kept off GitHub"] + added
        gi.write_text("\n".join(lines) + "\n")


def cmd_transport(args):
    members = load_members()
    if args.backend is None:
        t = members.get("transport")
        print(f"Transport: {t or '(not chosen)'}")
        for prob in transport_problems(t):
            print(f"  - {prob}")
        return 0
    if not _require_admin("transport"):
        return 1
    members["transport"] = args.backend
    if not save_json_signed(MEMBERS, members):
        return 1
    print(f"Transport set to {args.backend}.")
    for prob in transport_problems(args.backend):
        print(f"  - {prob}")
    return 0


def cmd_soften(args):
    if not _require_admin("soften"):
        return 1
    area = args.area
    doc = load_json(AREAS, {"areas": {}, "external": {}})
    ext = doc.get("external", {})
    if area not in ext:
        print(f"shared-brain: '{area}' is not hardened.")
        return 2
    dest_root = Path(ext[area])
    paths = doc["areas"].get(area, {}).get("paths", [])
    for p in paths:
        if "*" in p:
            continue
        src = dest_root / p.rstrip("/")
        dst = ROOT / p.rstrip("/")
        if src.exists():
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(src), str(dst))
        stub = ROOT / (p.rstrip("/") + ".moved.md")
        if stub.exists():
            stub.unlink()
    del doc["external"][area]
    if not save_json_signed(AREAS, doc):
        return 1
    print(f"{area} is back in the shared folder.")
    return 0


# Names sync clients give the losing copy when two people save the same file.
# Dropbox: "x (conflicted copy).md", "x (copia en conflicto).md".
# Google Drive and iCloud: a numbered twin, "x (1).md", "x 2.md", or "[Conflict]".
CONFLICT_WORDS = ("conflicted copy", "conflicto", "[conflict]")
NUMBERED_TWIN = re.compile(r"^(?P<base>.+?)(?: \((?P<n1>\d+)\)| (?P<n2>\d+))(?P<ext>\.[^.\s]+)?$")
SKIP_DIRS = {".git", "node_modules", ".venv", "__pycache__"}


def find_sync_conflicts() -> list:
    """Files that look like a sync client's duplicate. A numbered twin only
    counts when the original sits next to it, so "reel 2.md" alone is not
    flagged."""
    hits = []
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        present = set(filenames)
        for name in filenames:
            low = name.lower()
            if any(w in low for w in CONFLICT_WORDS):
                hits.append(Path(dirpath) / name)
                continue
            m = NUMBERED_TWIN.match(name)
            if m and (m.group("base") + (m.group("ext") or "")) in present:
                hits.append(Path(dirpath) / name)
    return sorted(hits)


def cmd_doctor(args):
    print("Signature check:")
    for name, ok in verify_all().items():
        print(f"  {name}: {'OK' if ok else 'FAILED'}")

    conflicts = find_sync_conflicts()
    if conflicts:
        print("\nSync conflicts found:")
        for c in conflicts:
            print(f"  {c.relative_to(ROOT)}")
    else:
        print("\nNo sync conflicts found.")
    if conflicts:
        print("  Each one is a second version of the file next to it: open both, keep "
              "what matters, delete the copy.")

    members = load_members()
    unbound = [m["id"] for m in members["members"] if not m.get("fingerprints")]
    if unbound:
        print(f"\nInvited, not yet arrived: {', '.join(unbound)}")

    bindings = load_bindings()
    if bindings.get("pending"):
        print(f"\nUnclaimed machines: {len(bindings['pending'])}")

    transport = members.get("transport")
    probs = transport_problems(transport)
    print(f"\nTransport: {transport or '(not chosen)'}"
          + ("" if probs else " - OK"))
    for prob in probs:
        print(f"  - {prob}")

    print(f"\nAdmin key on this machine: {'yes' if is_admin_machine() else 'no'}")
    return 0


def cmd_sign(args):
    if not is_admin_machine():
        print("shared-brain: this machine does not hold the admin key.")
        return 1
    members = load_members()
    bindings = load_bindings()
    changed = False
    for fp, b in list(bindings.get("bindings", {}).items()):
        for m in members["members"]:
            if m["id"] == b["member"] and fp not in m["fingerprints"]:
                m["fingerprints"].append(fp)
                changed = True
    if changed or bindings.get("bindings"):
        save_json_plain(MEMBERS, members)
        bindings["bindings"] = {}
        save_bindings(bindings)

    ok = True
    for f in (MEMBERS, ROLES, AREAS):
        if f.exists():
            ok = sign_file(f) and ok
    if LOCKDOWN_STATE.exists():
        LOCKDOWN_STATE.unlink()
    print("Signed: members.json, roles.json, areas.json." if ok else
          "shared-brain: signing failed for one or more files.")
    return 0 if ok else 1


def cmd_verify(args):
    checks = verify_all()
    for name, ok in checks.items():
        print(f"{name}: {'OK' if ok else 'FAILED'}")
    return 0 if all(checks.values()) else 1


# ---------------------------------------------------------------------------
# hooks
# ---------------------------------------------------------------------------

def _read_stdin_json():
    try:
        raw = sys.stdin.read()
        return json.loads(raw) if raw.strip() else {}
    except Exception:
        return {}


def _enter_lockdown(session_id: str, checks: dict, quiet: bool = False) -> None:
    LOCKDOWN_STATE.parent.mkdir(parents=True, exist_ok=True)
    LOCKDOWN_STATE.write_text(f"lockdown {session_id}")
    failed = [k for k, v in checks.items() if not v]
    failed_rel = f"team/{failed[0]}"
    if not quiet:
        print("SHARED-BRAIN: LOCKDOWN")
        print(f"{failed_rel} failed its signature check. "
              "Somebody edited a team file outside the skill.")
        print("Team mode will refuse every file tool this session. Tell the user: "
              '"The team files were changed by hand. Ask the admin to run '
              '/shared-brain sign on their machine."')
    admin = next((m for m in load_members()["members"] if m.get("role") == "admin"), None)
    if admin:
        log_activity(admin["id"], {"tool": "tamper", "path": failed_rel, "result": "denied"})


def hook_session_start(_args):
    if not team_mode_on():
        return 0

    checks, state = verify_settled()
    session_id = _read_stdin_json().get("session_id", "unknown")

    if state == "syncing":
        LOCKDOWN_STATE.parent.mkdir(parents=True, exist_ok=True)
        LOCKDOWN_STATE.write_text("syncing")
        print("SHARED-BRAIN: SYNCING")
        print("The team files changed in the last few minutes and Drive/Dropbox has not "
              "finished bringing them in. File tools wait until they match; this clears "
              "on its own. Tell the user: \"The shared folder is still syncing the team "
              "files. Give it a minute and ask again.\"")
        return 0

    if state == "tampered":
        _enter_lockdown(session_id, checks)
        return 0

    if LOCKDOWN_STATE.exists():
        LOCKDOWN_STATE.unlink()

    # Marks when this session began, so the Stop hook can tell "created during
    # this session" from "mtime happens to read as today" (a Drive/Dropbox
    # sync or a fresh clone stamps every pre-existing file with today's mtime,
    # which would otherwise false-positive the whole template on first run).
    state_dir = ROOT / ".claude" / "state"
    state_dir.mkdir(parents=True, exist_ok=True)
    (state_dir / f"shared-brain-session-{session_id}").write_text(str(datetime.now().timestamp()))

    member, status = current_member()
    if status == "known":
        role = member.get("role")
        areas_list = areas_for(member)
        all_areas = list(load_json(AREAS, {"areas": {}}).get("areas", {}).keys())
        closed = [a for a in all_areas if a not in areas_list]
        print(f"SHARED-BRAIN: you are {member['name']} ({member['id']}), role {role}.")
        print(f"Areas you can read and write: {', '.join(areas_list) or '(none)'}.")
        print(f"Areas closed to you: {', '.join(closed) or '(none)'}.")
        print("If a request needs a closed area, say so and stop. Do not work around it with Bash.")
        print(f'Sign every journal note you create with `author: {member["id"]}` in the frontmatter.')
        write_machine_deny_rules(member)

        if role == "admin":
            bindings = load_bindings()
            n_pending = len(bindings.get("pending", []))
            if n_pending:
                print(f"SHARED-BRAIN: {n_pending} pending machine(s), run /shared-brain status")
            transport = load_members().get("transport")
            probs = transport_problems(transport)
            if probs:
                print(f"SHARED-BRAIN: TRANSPORT ({transport or 'not chosen'}): {probs[0]}")
    elif status == "empty":
        print("SHARED-BRAIN: run /shared-brain init first")
    elif status in ("unknown", "visitor"):
        script = Path(__file__).resolve()
        print("SHARED-BRAIN: UNKNOWN MACHINE")
        print('Before anything else, ask the user: "This computer is new to the '
              'shared brain. What is your name?"')
        print(f'Then run: python3 "{script}" identify --name "<their answer>"')
        print("and read its output to the user. Do not do any other work before that.")
    return 0


_PATH_TOKEN_RE = re.compile(r"[A-Za-z0-9_.~/-]*[/.][A-Za-z0-9_.~/-]*")


def _bash_candidate_paths(command: str):
    out = []
    for tok in command.split():
        if tok.startswith("-") or "://" in tok:
            continue
        if not _PATH_TOKEN_RE.fullmatch(tok):
            continue
        out.append(tok)
    return out


_WRITE_VERBS = (">", ">>", "sed -i", "tee", "mv ", "rm ", "cp ")


def _bash_is_writeish(command: str) -> bool:
    return any(v in command for v in _WRITE_VERBS)


def hook_pre_tool_use(_args):
    if not team_mode_on():
        return 0
    data = _read_stdin_json()
    tool = data.get("tool_name", "")
    tool_input = data.get("tool_input", {})
    session_id = data.get("session_id", "unknown")

    if LOCKDOWN_STATE.exists():
        # Re-check on every call: a sync that finished, or an admin who just
        # signed, unlocks the session without a restart.
        checks = verify_all()
        failed = [k for k, v in checks.items() if not v]
        if not failed:
            LOCKDOWN_STATE.unlink()
        else:
            syncing = LOCKDOWN_STATE.read_text().startswith("syncing")
            if syncing and not recently_synced(failed):
                _enter_lockdown(session_id, checks, quiet=True)
                syncing = False
            if tool == "Read":
                fp = tool_input.get("file_path", "")
                if fp.endswith("team/README.md") or "/skills/shared-brain/" in fp:
                    return 0
            if syncing:
                sys.stderr.write("SHARED-BRAIN SYNCING: the team files are still arriving "
                                 "from Drive/Dropbox. Wait a minute and try again; this "
                                 "clears on its own.\n")
            else:
                sys.stderr.write("SHARED-BRAIN LOCKDOWN: team files failed verification. "
                                 "Ask the admin to run /shared-brain sign.\n")
            return 2

    member, status = current_member()
    if status == "known":
        role, member_id = member.get("role"), member["id"]
    elif status in ("unknown", "visitor"):
        role, member_id = VISITOR_ROLE, "visitor"
    else:
        return 0  # empty roster, nothing to gate yet

    candidates = []
    if tool in ("Read", "Edit", "Write", "MultiEdit"):
        if tool_input.get("file_path"):
            candidates.append(tool_input["file_path"])
    elif tool == "NotebookEdit":
        if tool_input.get("notebook_path"):
            candidates.append(tool_input["notebook_path"])
    elif tool in ("Glob", "Grep"):
        if tool_input.get("path"):
            candidates.append(tool_input["path"])
        else:
            return 0
    elif tool == "Bash":
        candidates.extend(_bash_candidate_paths(tool_input.get("command", "")))
    else:
        return 0

    for cand in candidates:
        r = rel(cand)
        if r is None:
            continue
        area = area_of(r)
        if area is None:
            continue

        is_write_tool = tool in ("Edit", "Write", "MultiEdit", "NotebookEdit")
        is_write_bash = tool == "Bash" and _bash_is_writeish(tool_input.get("command", ""))
        if r.startswith("team/") and (is_write_tool or is_write_bash):
            sys.stderr.write("SHARED-BRAIN: team files are changed only through "
                              "/shared-brain commands, never edited directly.\n")
            log_activity(member_id, {"session": session_id, "tool": "tamper",
                                      "path": r, "result": "denied"})
            return 2

        if r.startswith("team/"):
            continue  # reads of team/ are fine for everyone

        if not allowed(role, area):
            sys.stderr.write(
                f"SHARED-BRAIN: {r} is in area \"{area}\", closed to {member_id} ({role}). "
                "Tell the user and stop. The admin can open it with /shared-brain role.\n"
            )
            entry = {"session": session_id, "tool": tool, "path": r, "area": area, "result": "denied"}
            if tool == "Bash":
                entry["cmd"] = tool_input.get("command", "")[:160]
            log_activity(member_id, entry)
            return 2

    return 0


def hook_post_tool_use(_args):
    if not team_mode_on():
        return 0
    data = _read_stdin_json()
    tool = data.get("tool_name", "")
    if tool not in ("Edit", "Write", "MultiEdit", "NotebookEdit", "Bash"):
        return 0
    tool_input = data.get("tool_input", {})
    session_id = data.get("session_id", "unknown")

    member, status = current_member()
    if status == "known":
        member_id = member["id"]
    elif status in ("unknown", "visitor"):
        member_id = "visitor"
    else:
        return 0

    path = None
    area = None
    if tool == "Bash":
        cmd = tool_input.get("command", "")
        for cand in _bash_candidate_paths(cmd):
            r = rel(cand)
            if r and area_of(r):
                path, area = r, area_of(r)
                break
        entry = {"session": session_id, "tool": tool, "cmd": cmd[:160],
                  "path": path, "area": area, "result": "ok"}
    else:
        fp = tool_input.get("file_path") or tool_input.get("notebook_path", "")
        r = rel(fp)
        entry = {"session": session_id, "tool": tool, "path": r,
                  "area": area_of(r) if r else None, "result": "ok"}

    log_activity(member_id, entry)
    return 0


def hook_stop(_args):
    if not team_mode_on():
        return 0
    data = _read_stdin_json()
    if data.get("stop_hook_active"):
        return 0
    member, status = current_member()
    if status != "known":
        return 0

    session_id = data.get("session_id", "unknown")
    state_dir = ROOT / ".claude" / "state"
    state_dir.mkdir(parents=True, exist_ok=True)
    marker = state_dir / f"shared-brain-stop-{session_id}"
    if marker.exists():
        return 0

    session_start_file = state_dir / f"shared-brain-session-{session_id}"
    if not session_start_file.exists():
        return 0  # SessionStart never ran (team mode off then, or hook order issue): nothing to gate
    try:
        session_start_ts = float(session_start_file.read_text().strip())
    except (OSError, ValueError):
        return 0

    unsigned = []
    for subfolder in ("sessions", "daily", "decisions"):
        folder = ROOT / "journal" / subfolder
        if not folder.exists():
            continue
        for md in folder.glob("*.md"):
            if md.name == "README.md":
                continue
            try:
                if md.stat().st_mtime <= session_start_ts:
                    continue  # existed before this session started
            except OSError:
                continue
            text = md.read_text(errors="ignore")
            if "author:" not in text[:400]:
                unsigned.append(str(md.relative_to(ROOT)))

    if unsigned:
        marker.write_text(session_id)
        sys.stderr.write(
            f'SHARED-BRAIN: add "author: {member["id"]}" to the frontmatter of: '
            + ", ".join(unsigned) + "\n"
        )
        return 2
    return 0


HOOKS = {
    "session-start": hook_session_start,
    "pre-tool-use": hook_pre_tool_use,
    "post-tool-use": hook_post_tool_use,
    "stop": hook_stop,
}


def cmd_hook(args):
    fn = HOOKS.get(args.hook_name)
    if not fn:
        sys.stderr.write(f"shared-brain: unknown hook '{args.hook_name}'\n")
        return 0
    try:
        return fn(args) or 0
    except Exception as e:
        sys.stderr.write(f"SHARED-BRAIN hook error: {e}\n")
        return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser():
    import argparse
    p = argparse.ArgumentParser(prog="sb.py")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("init"); s.add_argument("--name", required=True)
    s.add_argument("--transport", choices=TRANSPORTS, default=None); s.set_defaults(func=cmd_init)
    s = sub.add_parser("transport"); s.add_argument("backend", nargs="?", choices=TRANSPORTS)
    s.set_defaults(func=cmd_transport)
    s = sub.add_parser("identify"); s.add_argument("--name", required=True); s.set_defaults(func=cmd_identify)
    s = sub.add_parser("status"); s.set_defaults(func=cmd_status)
    s = sub.add_parser("add"); s.add_argument("name"); s.add_argument("--role"); s.set_defaults(func=cmd_add)
    s = sub.add_parser("role"); s.add_argument("member_id"); s.add_argument("role"); s.set_defaults(func=cmd_role)
    s = sub.add_parser("remove"); s.add_argument("member_id"); s.set_defaults(func=cmd_remove)
    s = sub.add_parser("log")
    s.add_argument("member_id"); s.add_argument("window", nargs="?", default="7d")
    s.add_argument("--denied", action="store_true"); s.set_defaults(func=cmd_log)
    s = sub.add_parser("areas"); s.set_defaults(func=cmd_areas)
    s = sub.add_parser("harden"); s.add_argument("area"); s.add_argument("--yes", action="store_true")
    s.set_defaults(func=cmd_harden)
    s = sub.add_parser("soften"); s.add_argument("area"); s.add_argument("--yes", action="store_true")
    s.set_defaults(func=cmd_soften)
    s = sub.add_parser("doctor"); s.set_defaults(func=cmd_doctor)
    s = sub.add_parser("sign"); s.set_defaults(func=cmd_sign)
    s = sub.add_parser("verify"); s.set_defaults(func=cmd_verify)
    s = sub.add_parser("hook"); s.add_argument("hook_name"); s.set_defaults(func=cmd_hook)

    return p


def main():
    parser = build_parser()
    args = parser.parse_args()
    rc = args.func(args)
    sys.exit(rc or 0)


if __name__ == "__main__":
    main()
