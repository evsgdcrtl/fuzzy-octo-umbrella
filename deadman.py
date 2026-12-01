#!/usr/bin/env python3
"""ubuntu-deadman-switch: encrypt chosen folders if you miss a check-in.

Commands (run as root, e.g. `sudo deadman checkin`):
  configure   set passwords, GPG public key, folders and timeout
  checkin     enter your password to reset the 24 h timer
  status      show the time left before the switch fires
  test        encrypt the folders now WITHOUT deleting anything or changing state
  check       run by the systemd timer; fires the switch when time is up

Optional LUKS actions when it fires: close (unmount + lock) data volumes, and/or erase
all keyslots of a LUKS device (a GPG-encrypted header backup is the way back).

Encryption uses GPG with a PUBLIC key only. The private key never lives on this
machine, so nobody here (including an attacker with root) can decrypt the vault.
"""
from __future__ import annotations

import argparse
import base64
import fcntl
import getpass
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

ETC = Path(os.environ.get("DEADMAN_ETC", "/etc/deadman"))
VAR = Path(os.environ.get("DEADMAN_VAR", "/var/lib/deadman"))
CONFIG = ETC / "config.json"
GNUPGHOME = ETC / "gnupg"
STATE = VAR / "state.json"
LOCKFILE = VAR / "lock"
SERVICE = "deadman.service"

# Paths that may never be a target (encrypting + deleting them would brick the system).
PROTECTED = {
    "/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib32", "/lib64",
    "/media", "/mnt", "/opt", "/proc", "/root", "/run", "/sbin", "/snap", "/srv",
    "/sys", "/tmp", "/usr", "/var", "/var/lib",
}

SCRYPT_N, SCRYPT_R, SCRYPT_P = 2**15, 8, 1
SCRYPT_MAXMEM = 64 * 1024 * 1024


# --------------------------------------------------------------------------- utils

def now() -> float:
    return time.time()


def when(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")


def duration(seconds: float) -> str:
    seconds = max(0, int(seconds))
    h, rem = divmod(seconds, 3600)
    return f"{h}h {rem // 60:02d}m"


def log(msg: str) -> None:
    print(f"deadman: {msg}", flush=True)  # stdout ends up in the journal under systemd


def wall(msg: str) -> None:
    try:
        subprocess.run(["wall", msg], check=False, timeout=10)
    except (OSError, subprocess.SubprocessError):
        pass


def uptime() -> float | None:
    try:
        return float(Path("/proc/uptime").read_text().split()[0])
    except (OSError, ValueError):
        return None


def read_json(path: Path, default=None):
    try:
        return json.loads(path.read_text())
    except FileNotFoundError:
        return default


def write_json(path: Path, data) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f, indent=2)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def require_root() -> None:
    if os.geteuid() != 0:
        sys.exit("deadman: run this as root (sudo deadman ...)")


class Lock:
    """Serialise check-ins and timer runs."""

    def __enter__(self):
        VAR.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.f = open(LOCKFILE, "w")
        fcntl.flock(self.f, fcntl.LOCK_EX)
        return self

    def __exit__(self, *exc):
        fcntl.flock(self.f, fcntl.LOCK_UN)
        self.f.close()


def load_config() -> dict:
    cfg = read_json(CONFIG)
    if not cfg:
        sys.exit(f"deadman: not configured. Run: sudo deadman configure")
    return cfg


def load_state() -> dict:
    return read_json(STATE, {}) or {}


# ----------------------------------------------------------------------- passwords

def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def hash_password(pw: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(pw.encode(), salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P,
                        maxmem=SCRYPT_MAXMEM, dklen=32)
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${_b64(salt)}${_b64(dk)}"


def verify_password(pw: str, stored: str) -> bool:
    try:
        _, n, r, p, salt, dk = stored.split("$")
        want = base64.b64decode(dk)
        got = hashlib.scrypt(pw.encode(), salt=base64.b64decode(salt), n=int(n), r=int(r),
                             p=int(p), maxmem=SCRYPT_MAXMEM, dklen=len(want))
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(got, want)


# ----------------------------------------------------------------------------- gpg

def gpg_cmd(*args: str) -> list[str]:
    return ["gpg", "--homedir", str(GNUPGHOME), "--batch", "--no-tty", *args]


def import_public_key(path: str) -> str:
    GNUPGHOME.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(GNUPGHOME, 0o700)
    show = subprocess.run(gpg_cmd("--with-colons", "--import-options", "show-only", "--import", path),
                          capture_output=True, text=True)
    if show.returncode != 0:
        sys.exit(f"deadman: could not read key file:\n{show.stderr}")
    lines = show.stdout.splitlines()
    if any(line.startswith(("sec:", "ssb:")) for line in lines):
        sys.exit("deadman: that file contains a PRIVATE key. Keep it off this machine.\n"
                 "Export only the public part:  gpg --export --armor YOUR_KEY_ID > deadman.pub")
    fprs, want = [], False
    for line in lines:
        fields = line.split(":")
        if fields[0] == "pub":
            want = True
        elif fields[0] == "sub":
            want = False
        elif fields[0] == "fpr" and want:
            fprs.append(fields[9])
            want = False
    if len(fprs) != 1:
        sys.exit(f"deadman: expected exactly one public key in the file, found {len(fprs)}")
    imp = subprocess.run(gpg_cmd("--import", path), capture_output=True, text=True)
    if imp.returncode != 0:
        sys.exit(f"deadman: gpg import failed:\n{imp.stderr}")
    return fprs[0]


def check_can_encrypt(fpr: str) -> None:
    r = subprocess.run(gpg_cmd("--trust-model", "always", "--recipient", fpr, "--encrypt"),
                       input=b"deadman self-test", capture_output=True)
    if r.returncode != 0:
        sys.exit(f"deadman: cannot encrypt to key {fpr} (expired? no encryption subkey?):\n"
                 f"{r.stderr.decode(errors='replace')}")
    secret = subprocess.run(gpg_cmd("--with-colons", "--list-secret-keys"), capture_output=True, text=True)
    if secret.stdout.strip():
        log(f"WARNING: {GNUPGHOME} contains a secret key. Remove it; only the public key belongs here.")


# ----------------------------------------------------------------- targets & encrypt

def validate_targets(targets: list[str], vault: Path) -> list[str]:
    vault = vault.resolve()
    resolved: list[Path] = []
    for t in targets:
        p = Path(t).expanduser()
        if not p.is_absolute():
            sys.exit(f"deadman: target must be an absolute path: {t}")
        p = p.resolve()
        if str(p) in PROTECTED:
            sys.exit(f"deadman: refusing protected system path as a target: {p}")
        for special in (vault, ETC.resolve(), VAR.resolve()):
            if p == special or special in p.parents or p in special.parents:
                sys.exit(f"deadman: target {p} overlaps {special}")
        for other in resolved:
            if p == other or other in p.parents or p in other.parents:
                sys.exit(f"deadman: targets overlap: {p} and {other}")
        resolved.append(p)
    return [str(p) for p in resolved]


def encrypt_target(target: str, fpr: str, vault: Path, stamp: str) -> Path:
    src = Path(target)
    name = re.sub(r"[^A-Za-z0-9._-]+", "_", str(src).strip("/")) or "root"
    out = vault / f"{name}-{stamp}.tar.gpg"
    part = out.with_name(out.name + ".partial")
    tar = subprocess.Popen(["tar", "--create", "--file=-", "--directory", str(src.parent), "--", src.name],
                           stdout=subprocess.PIPE)
    g = subprocess.Popen(gpg_cmd("--yes", "--trust-model", "always", "--recipient", fpr,
                                 "--output", str(part), "--encrypt"),
                         stdin=tar.stdout, stderr=subprocess.PIPE)
    tar.stdout.close()  # so tar gets SIGPIPE if gpg dies
    _, gerr = g.communicate()
    trc = tar.wait()
    if trc != 0 or g.returncode != 0 or not part.exists() or part.stat().st_size == 0:
        part.unlink(missing_ok=True)
        raise RuntimeError(f"tar rc={trc}, gpg rc={g.returncode}: {gerr.decode(errors='replace').strip()}")
    os.chmod(part, 0o600)
    os.replace(part, out)
    dfd = os.open(vault, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)
    return out


def remove_plaintext(target: str) -> None:
    p = Path(target)
    if p.is_dir() and not p.is_symlink():
        shutil.rmtree(p)
    else:
        p.unlink()


# ---------------------------------------------------------------------------- LUKS

MAPPER_RE = re.compile(r"^[A-Za-z0-9._+-]+$")
# A LUKS volume mounted on one of these can't be closed while the system runs.
UNCLOSABLE_MOUNTS = [Path(p) for p in ("/", "/usr", "/boot", "/etc", "/var", "/opt")]


def run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, **kw)
    except FileNotFoundError as e:
        return subprocess.CompletedProcess(cmd, 127, "", str(e))


def lsblk(*devices: str) -> list[dict]:
    """Block devices as dicts (NAME, TYPE, FSTYPE, UUID, MOUNTPOINT), parents before children."""
    r = run(["lsblk", "-Ppno", "NAME,TYPE,FSTYPE,UUID,MOUNTPOINT", *devices])
    return [dict(re.findall(r'([A-Z:]+)="([^"]*)"', line)) for line in r.stdout.splitlines()]


def luks_uuid(dev: str) -> str | None:
    if run(["cryptsetup", "isLuks", dev]).returncode != 0:
        return None
    return run(["cryptsetup", "luksUUID", dev]).stdout.strip() or None


def validate_luks_close(names: list[str], vault: Path) -> list[str]:
    keep = [ETC.resolve(), VAR.resolve(), vault.resolve(), Path("/opt/deadman")]
    out = []
    for name in names:
        if not MAPPER_RE.match(name):
            sys.exit(f"deadman: not a valid /dev/mapper name: {name}")
        dev = f"/dev/mapper/{name}"
        if not os.path.exists(dev):
            log(f"note: {dev} is not open right now; it will be closed if it is open when the switch fires")
        for node in lsblk(dev) if os.path.exists(dev) else []:
            m = node.get("MOUNTPOINT", "")
            if not m.startswith("/"):
                continue
            mp = Path(m)
            if mp in UNCLOSABLE_MOUNTS or any(k == mp or mp in k.parents for k in keep):
                sys.exit(f"deadman: {name} holds {mp}, which the system or the switch itself needs. "
                         f"Use luks_erase for the system disk instead.")
        out.append(name)
    return out


def backup_luks_header(dev: str, fpr: str, outdir: Path) -> dict:
    """Back up a LUKS header, encrypted to the GPG key. Needed to undo luksErase."""
    uuid = luks_uuid(dev)
    if not uuid:
        sys.exit(f"deadman: {dev} is not a LUKS device")
    outdir.mkdir(mode=0o700, parents=True, exist_ok=True)
    out = outdir / f"{uuid}.luksheader.gpg"
    tmp_root = "/run" if os.path.isdir("/run") else None  # tmpfs: raw header never touches disk
    with tempfile.TemporaryDirectory(dir=tmp_root) as td:
        os.chmod(td, 0o700)
        raw = Path(td) / "header.img"
        r = run(["cryptsetup", "luksHeaderBackup", dev, "--header-backup-file", str(raw)])
        if r.returncode != 0:
            sys.exit(f"deadman: luksHeaderBackup failed for {dev}:\n{r.stderr}")
        g = run(gpg_cmd("--yes", "--trust-model", "always", "--recipient", fpr,
                        "--output", str(out), "--encrypt", str(raw)))
        if g.returncode != 0:
            sys.exit(f"deadman: could not encrypt header backup:\n{g.stderr}")
    os.chmod(out, 0o600)
    return {"device": f"/dev/disk/by-uuid/{uuid}", "uuid": uuid, "header_backup": str(out)}


def luks_close(name: str) -> str:
    dev = f"/dev/mapper/{name}"
    if not os.path.exists(dev):
        return "not open"
    nodes = lsblk(dev)  # the mapping itself, then LVM volumes inside it
    mounts = [(n["NAME"], n["MOUNTPOINT"]) for n in nodes if n.get("MOUNTPOINT")]
    for node, m in sorted(mounts, key=lambda x: len(x[1]), reverse=True):  # deepest first
        if m == "[SWAP]":
            run(["swapoff", node])
            continue
        if run(["umount", m]).returncode != 0:
            run(["fuser", "-km", m])  # kill whatever holds it open
            time.sleep(1)
            r = run(["umount", m])
            if r.returncode != 0:
                return f"umount {m} failed: {r.stderr.strip()}"
    for n in reversed(nodes[1:]):
        if n.get("TYPE") == "lvm":
            run(["dmsetup", "remove", n["NAME"]])
    r = run(["cryptsetup", "close", name])
    return "closed" if r.returncode == 0 else f"close failed: {r.stderr.strip()}"


def luks_erase(entry: dict) -> str:
    dev = entry["device"]
    if not os.path.exists(dev):
        return "device not found"
    uuid = luks_uuid(dev)
    if uuid != entry["uuid"]:
        return f"refused: UUID is {uuid}, expected {entry['uuid']}"
    if not Path(entry["header_backup"]).is_file():
        log(f"warning: header backup {entry['header_backup']} missing here; relying on your off-machine copy")
    r = run(["cryptsetup", "luksErase", "--batch-mode", dev])
    return "keyslots erased" if r.returncode == 0 else f"erase failed: {r.stderr.strip()}"


def luks_actions(cfg: dict, test: bool) -> list[dict]:
    results = []
    for name in cfg.get("luks_close", []):
        if test:
            state = "open" if os.path.exists(f"/dev/mapper/{name}") else "not open"
            results.append({"luks_close": name, "result": f"would close ({state})"})
        else:
            res = luks_close(name)
            log(f"LUKS close {name}: {res}")
            results.append({"luks_close": name, "result": res})
    for entry in cfg.get("luks_erase", []):
        if test:
            ok = luks_uuid(entry["device"]) == entry["uuid"]
            results.append({"luks_erase": entry["device"],
                            "result": "would erase keyslots" if ok else "WOULD FAIL: device/UUID not found"})
        else:
            res = luks_erase(entry)
            log(f"LUKS erase {entry['device']}: {res}")
            results.append({"luks_erase": entry["device"], "result": res})
    return results


def fire(cfg: dict, state: dict, reason: str, *, test: bool = False) -> list[dict]:
    vault = Path(cfg["vault_dir"])
    targets = validate_targets(cfg["targets"], vault)
    vault.mkdir(mode=0o700, parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + ("-TEST" if test else "")
    delete = bool(cfg.get("delete_plaintext")) and not test

    if not test:
        state.update(status="triggering", reason=reason, triggered_at=now())
        write_json(STATE, state)
        log(f"SWITCH FIRED ({reason}). Encrypting {len(targets)} target(s).")

    results = []
    for t in targets:
        entry: dict = {"target": t}
        if not os.path.lexists(t):
            entry["result"] = "missing (already removed?)"
            log(f"skip {t}: not present")
            results.append(entry)
            continue
        try:
            out = encrypt_target(t, cfg["gpg_fingerprint"], vault, stamp)
            entry.update(result="encrypted", file=str(out))
            log(f"encrypted {t} -> {out}")
        except Exception as e:  # keep going with the other targets
            entry.update(result=f"FAILED: {e}")
            log(f"FAILED to encrypt {t}: {e} (plaintext left in place)")
            results.append(entry)
            continue
        if delete:
            try:
                remove_plaintext(t)
                entry["plaintext"] = "deleted"
                log(f"deleted plaintext {t}")
            except Exception as e:
                entry["plaintext"] = f"delete failed: {e}"
                log(f"could not delete plaintext {t}: {e}")
        results.append(entry)

    # LUKS runs after the folders, since closing/erasing may cut off access to them.
    results += luks_actions(cfg, test)
    if test:
        return results

    erased = any(r.get("result") == "keyslots erased" for r in results)
    state.update(status="triggered", results=results, finished_at=now())
    write_json(STATE, state)
    wall("Dead man's switch fired: protected data has been encrypted.")
    if cfg.get("lock_sessions", True):
        subprocess.run(["loginctl", "lock-sessions"], check=False)
    # After luksErase the volume key still sits in RAM until power-off, so always power off.
    if cfg.get("poweroff_after") or erased:
        subprocess.run(["systemctl", "poweroff", "--force"] if erased else ["systemctl", "poweroff"],
                       check=False)
    return results


# ------------------------------------------------------------------------ commands

def cmd_check(_args) -> int:
    cfg = load_config()
    with Lock():
        st = load_state()
        status = st.get("status")
        if status == "triggered":
            return 0
        if status in ("panic", "triggering"):
            if status == "triggering":
                log("previous run did not finish; resuming")
            fire(cfg, st, st.get("reason", "panic"))
            return 0
        last = st.get("last_checkin")
        if last is None:
            write_json(STATE, {"status": "active", "last_checkin": now()})
            log("no check-in on record; timer started now")
            return 0

        left = last + float(cfg["timeout_hours"]) * 3600 - now()
        if left <= 0:
            up, grace = uptime(), float(cfg.get("boot_grace_minutes", 15)) * 60
            if up is not None and up < grace:
                msg = (f"Dead man's switch deadline passed while this machine was off. "
                       f"Run 'sudo deadman checkin' within {duration(grace - up)} or folders get encrypted.")
                log(msg)
                wall(msg)
                return 0
            fire(cfg, st, "timeout")
            return 0

        if left <= float(cfg.get("warn_hours", 2)) * 3600 and now() - st.get("last_warned", 0) >= 3600:
            wall(f"Dead man's switch: {duration(left)} left. Run: sudo deadman checkin")
            st["last_warned"] = now()
            write_json(STATE, st)
    return 0


def cmd_checkin(_args) -> int:
    cfg = load_config()
    pw = getpass.getpass("Check-in password: ")
    # Always run both hashes so timing does not reveal which one matched.
    is_panic = verify_password(pw, cfg["panic_hash"])
    is_normal = verify_password(pw, cfg["normal_hash"])
    nxt = now() + float(cfg["timeout_hours"]) * 3600

    if is_panic:
        with Lock():
            st = load_state()
            st.update(status="panic", reason="panic")
            write_json(STATE, st)
        # Look exactly like a normal check-in, then fire in the background.
        print(f"Checked in. Next deadline: {when(nxt)}")
        r = subprocess.run(["systemctl", "start", "--no-block", SERVICE], capture_output=True)
        if r.returncode != 0:
            cmd_check(None)
        return 0

    if is_normal:
        with Lock():
            prev = load_state()
            write_json(STATE, {"status": "active", "last_checkin": now()})
        if prev.get("status") == "triggered":
            print("Note: the switch had already fired; see 'sudo deadman status' output before this reset.")
        print(f"Checked in. Next deadline: {when(nxt)}")
        return 0

    time.sleep(3)
    log("failed check-in attempt")
    print("Wrong password.")
    return 1


def cmd_status(_args) -> int:
    cfg = load_config()
    st = load_state()
    print(f"status:        {st.get('status', 'not started')}")
    if st.get("last_checkin"):
        deadline = st["last_checkin"] + float(cfg["timeout_hours"]) * 3600
        print(f"last check-in: {when(st['last_checkin'])}")
        print(f"deadline:      {when(deadline)}  ({duration(deadline - now())} left)")
    print(f"targets:       {', '.join(cfg['targets']) or '-'}")
    print(f"vault:         {cfg['vault_dir']}")
    print(f"delete plain:  {cfg.get('delete_plaintext', False)}")
    print(f"luks close:    {', '.join(cfg.get('luks_close', [])) or '-'}")
    print(f"luks erase:    {', '.join(e['device'] for e in cfg.get('luks_erase', [])) or '-'}")
    for r in st.get("results", []):
        print(f"  {r}")
    return 0


def cmd_test(_args) -> int:
    cfg = load_config()
    with Lock():
        results = fire(cfg, {}, "test", test=True)
    print("\nTest run (nothing deleted, timer unchanged):")
    for r in results:
        what = r.get("target") or r.get("luks_close") or r.get("luks_erase")
        print(f"  {what}: {r['result']}" + (f" -> {r['file']}" if "file" in r else ""))
    print("\nCopy a .tar.gpg to the machine holding your PRIVATE key and check it opens:\n"
          "  gpg --decrypt FILE.tar.gpg | tar -tvf -\n"
          f"Then delete the -TEST files from {cfg['vault_dir']}.")
    ok = all(r["result"] == "encrypted" or r["result"].startswith("would") for r in results)
    return 0 if ok else 1


def _ask(prompt: str, default: str | None = None) -> str:
    suffix = f" [{default}]" if default not in (None, "") else ""
    ans = input(f"{prompt}{suffix}: ").strip()
    return ans or (default or "")


def _yes(prompt: str, default: bool) -> bool:
    return _ask(f"{prompt} (y/n)", "y" if default else "n").lower().startswith("y")


def _new_password(label: str) -> str:
    while True:
        a = getpass.getpass(f"{label}: ")
        if len(a) < 8:
            print("  Use at least 8 characters.")
            continue
        if a != getpass.getpass("  Repeat: "):
            print("  Passwords did not match.")
            continue
        return a


def configure_luks(old: dict, fpr: str, vault: Path) -> tuple[list[str], list[dict]]:
    close_names: list[str] = list(old.get("luks_close", []))
    erase_entries: list[dict] = list(old.get("luks_erase", []))
    nodes = lsblk()
    luks_parts = [n for n in nodes if n.get("FSTYPE") == "crypto_LUKS"]
    if not luks_parts and not close_names and not erase_entries:
        print("\nNo LUKS volumes found; skipping LUKS options.")
        return [], []

    print("\n== LUKS ==")
    for p in luks_parts:
        print(f"  {p['NAME']}  UUID={p.get('UUID', '')}")
    for n in nodes:
        if n.get("TYPE") == "crypt":
            mounts = [c.get("MOUNTPOINT") for c in lsblk(n["NAME"]) if c.get("MOUNTPOINT")]
            print(f"  open: {Path(n['NAME']).name} -> {', '.join(mounts) or '(not mounted)'}")

    print("\nCLOSE: unmount a LUKS volume and remove its key from RAM. Your passphrase still opens it.\n"
          "  For data disks/partitions, not the one the system runs from.")
    if _yes("Close LUKS volumes when it fires", bool(close_names)):
        raw = _ask("Mapper names, comma separated (the 'open:' names above)", ",".join(close_names))
        close_names = validate_luks_close([s.strip() for s in raw.split(",") if s.strip()], vault)
    else:
        close_names = []

    print("\nERASE: wipe every LUKS keyslot, then power off. After that, the passphrase alone opens\n"
          "  NOTHING. The only way back is the header backup made now, decrypted with your private key.\n"
          "  This works on the system disk too. If the header backup is lost, the disk is gone for good.")
    if not _yes("Erase LUKS keyslots when it fires (DESTRUCTIVE)", bool(erase_entries)):
        return close_names, []
    default = ",".join(e["device"] for e in erase_entries)
    raw = _ask("LUKS devices to erase, comma separated (e.g. /dev/nvme0n1p3)", default)
    header_dir = ETC / "luks-headers"
    erase_entries = [backup_luks_header(d.strip(), fpr, header_dir) for d in raw.split(",") if d.strip()]
    print("\nEncrypted header backups written:")
    for e in erase_entries:
        print(f"  {e['header_backup']}   ({e['device']})")
    print("COPY THESE OFF THIS MACHINE NOW (USB stick, cloud). If they only live on the erased disk\n"
          "they are erased with it. Re-run 'sudo deadman configure' if you change a LUKS passphrase.")
    if _ask("Type ERASE to confirm") != "ERASE":
        print("  Not confirmed; erase disabled.")
        return close_names, []
    return close_names, erase_entries


def cmd_configure(_args) -> int:
    old = read_json(CONFIG, {}) or {}
    print("== Dead man's switch setup ==\n")

    normal = _new_password("Normal check-in password")
    while True:
        panic = _new_password("Panic/duress password (fires the switch immediately, looks like a normal check-in)")
        if panic != normal:
            break
        print("  Panic password must differ from the normal one.")

    fpr = old.get("gpg_fingerprint")
    if not fpr or _yes(f"Import a new GPG public key? (current: {fpr or 'none'})", not fpr):
        path = _ask("Path to your GPG PUBLIC key file (e.g. deadman.pub)")
        fpr = import_public_key(path)
    check_can_encrypt(fpr)
    print(f"  Using key {fpr}")

    print("\nFolders/files to encrypt, one absolute path per line, blank line to finish.")
    if old.get("targets"):
        print(f"  (blank right away keeps: {', '.join(old['targets'])})")
    targets: list[str] = []
    while True:
        line = input("  path: ").strip()
        if not line:
            break
        targets.append(line)
    targets = targets or old.get("targets", [])

    vault = Path(_ask("Where to store encrypted archives", old.get("vault_dir", str(VAR / "vault"))))
    targets = validate_targets(targets, vault)

    timeout = float(_ask("Hours without check-in before firing", str(old.get("timeout_hours", 24))))
    warn = float(_ask("Start warning this many hours before", str(old.get("warn_hours", 2))))
    grace = float(_ask("Minutes of grace after boot if the deadline passed while off",
                       str(old.get("boot_grace_minutes", 15))))

    print("\nDelete the plaintext after it is encrypted?\n"
          "  Without this, the originals stay readable and the switch only makes an encrypted copy.\n"
          "  With it, the ONLY way back is your private key. Lose it and the data is gone.")
    delete = _yes("Delete plaintext after encrypting", bool(old.get("delete_plaintext", False)))
    lock = _yes("Lock all sessions when it fires", bool(old.get("lock_sessions", True)))
    poweroff = _yes("Power off when it fires", bool(old.get("poweroff_after", False)))

    close_names, erase_entries = configure_luks(old, fpr, vault)
    if erase_entries:
        poweroff = True
    if not targets and not close_names and not erase_entries:
        sys.exit("deadman: nothing to protect (no folders and no LUKS volumes)")

    cfg = {
        "normal_hash": hash_password(normal),
        "panic_hash": hash_password(panic),
        "gpg_fingerprint": fpr,
        "targets": targets,
        "vault_dir": str(vault),
        "timeout_hours": timeout,
        "warn_hours": warn,
        "boot_grace_minutes": grace,
        "delete_plaintext": delete,
        "lock_sessions": lock,
        "poweroff_after": poweroff,
        "luks_close": close_names,
        "luks_erase": erase_entries,
    }
    ETC.mkdir(mode=0o700, parents=True, exist_ok=True)
    write_json(CONFIG, cfg)
    with Lock():
        write_json(STATE, {"status": "active", "last_checkin": now()})
    print(f"\nSaved {CONFIG}. Timer started; deadline {when(now() + timeout * 3600)}.")
    print("Next: run 'sudo deadman test' and confirm you can decrypt the result with your private key.")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(prog="deadman", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, fn in [("configure", cmd_configure), ("checkin", cmd_checkin), ("status", cmd_status),
                     ("test", cmd_test), ("check", cmd_check)]:
        sub.add_parser(name).set_defaults(fn=fn)
    args = ap.parse_args()
    require_root()
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
