#!/usr/bin/env python3
"""One-way, fail-closed, redacted Surge inventory. Python 3.8+, macOS/Linux."""
import argparse
import contextlib
import datetime as dt
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import unicodedata

EXTENSIONS = {".conf", ".dconf", ".sgmodule", ".list", ".txt", ".js"}
# Darwin sys/stat.h: SF_DATALESS is a synthetic, read-only flag.
DATALESS = getattr(stat, "SF_DATALESS", 0x40000000) if sys.platform == "darwin" else 0
MAX_FILE = 32 * 1024 * 1024
MAX_TOTAL = 128 * 1024 * 1024
SECTIONS = {s.lower(): s for s in (
    "General", "Proxy", "Proxy Group", "Rule", "Host", "URL Rewrite",
    "Header Rewrite", "Body Rewrite", "Script", "MITM", "SSID Setting",
    "WireGuard", "Panel", "Rule Set", "Replica", "DNS", "Map Local",
)}
PROTOCOLS = set("direct reject reject-tinygif http https socks5 socks5-tls ss ssr vmess vless trojan snell wireguard hysteria2 tuic ssh external group".split())
GROUPS = set("select url-test fallback load-balance smart subnet".split())
RULE_KINDS = set("DOMAIN DOMAIN-SUFFIX DOMAIN-KEYWORD DOMAIN-SET IP-CIDR IP-CIDR6 IP-ASN GEOIP GEOSITE RULE-SET PROCESS-NAME PROCESS-PATH USER-AGENT URL-REGEX AND OR NOT FINAL DEST-PORT SRC-IP SRC-PORT PROTOCOL IN-PORT DEVICE-NAME".split())
SAFE_KEYS = set("loglevel dns-server encrypted-dns-server ipv6 skip-proxy tun-excluded-routes http-api external-controller-access ca-passphrase ca-p12 hostname enable dns-fallback proxy-test-url internet-test-url test-timeout always-real-ip policy-path".split())


class Stop(Exception):
    pass


def flag(name, default):
    value = os.environ.get(name, default)
    if value not in ("0", "1"):
        raise Stop(name + " must be 0 or 1")
    return value == "1"


def git(repo, *args, allowed=(0,)):
    # Suppress remote URLs, secret-bearing diffs and hook output in launchd logs.
    # Honor normal commit/push hooks and signing settings.
    # Optional locks disabled even in read-only status.
    try:
        process = subprocess.run(
            ["git", "--no-optional-locks", "-c", "core.fsmonitor=false",
             *args], cwd=str(repo),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=dict(os.environ, GIT_TERMINAL_PROMPT="0"), timeout=120,
        )
    except subprocess.TimeoutExpired:
        raise Stop("git " + args[0] + " timed out; inspect locally")
    if process.returncode not in allowed:
        raise Stop("git " + args[0] + " failed (exit " + str(process.returncode) + "); inspect locally")
    return process.stdout, process.returncode


def get(repo, *args):
    return git(repo, *args)[0].decode("utf-8", "surrogateescape").strip()


def dirty(repo):
    return bool(git(repo, "status", "--porcelain=v1", "-z", "--untracked-files=all")[0])


def identity(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_size, st.st_mtime_ns,
            st.st_ctime_ns, getattr(st, "st_flags", 0))


def is_dataless(st):
    return bool(getattr(st, "st_flags", 0) & DATALESS)


def scan(root):
    """Inventory all supported files, all depths; no opening/hydration commands."""
    files, issues, normalized = {}, [], set()

    def walk(directory):
        try:
            with os.scandir(directory) as entries:
                for entry in sorted(entries, key=lambda e: e.name):
                    path = Path(entry.path)
                    rel = path.relative_to(root).as_posix()
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        issues.append(("unreadable metadata", rel))
                        continue
                    if entry.name.lower().endswith(".icloud") or is_dataless(st):
                        issues.append(("cloud-only / dataless", rel))
                        continue
                    if entry.name.casefold() == ".git":
                        issues.append(("unexpected Git metadata", rel))
                        continue
                    if stat.S_ISLNK(st.st_mode):
                        issues.append(("symlink refused", rel))
                        continue
                    if stat.S_ISDIR(st.st_mode):
                        walk(path)
                        continue
                    if path.suffix.lower() not in EXTENSIONS:
                        continue
                    if not stat.S_ISREG(st.st_mode):
                        issues.append(("not a regular file", rel))
                        continue
                    key = unicodedata.normalize("NFC", rel).casefold()
                    if key in normalized:
                        issues.append(("case/Unicode path collision", rel))
                        continue
                    normalized.add(key)
                    files[rel] = st
                    if not 0 < st.st_size <= MAX_FILE:
                        issues.append(("empty or oversize file", rel))
        except OSError:
            issues.append(("directory enumeration failed", directory.relative_to(root).as_posix()))

    try:
        root_stat = root.lstat()
        if not stat.S_ISDIR(root_stat.st_mode) or is_dataless(root_stat):
            return {}, [("source is not a materialized directory", ".")]
    except OSError:
        return {}, [("source directory unavailable", ".")]
    walk(root)
    if not files:
        issues.append(("no supported files", "."))
    required = os.environ.get("SURGE_REQUIRED_PROFILE", "")
    if required and required not in files:
        issues.append(("required profile missing", required))
    if sum(st.st_size for st in files.values()) > MAX_TOTAL:
        issues.append(("total source size exceeds safety limit", "."))
    return files, issues


def checked_read(path, expected):
    # Check again immediately before open; refuse symlinks and known dataless files.
    if identity(path.lstat()) != identity(expected) or is_dataless(expected):
        raise Stop("source changed or became dataless; try again after sync settles")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        if identity(os.fstat(f.fileno())) != identity(expected):
            raise Stop("source changed while opening")
        data = f.read(MAX_FILE + 1)
        if (len(data) != expected.st_size or
                identity(os.fstat(f.fileno())) != identity(expected) or
                identity(path.lstat()) != identity(expected)):
            raise Stop("source changed while reading")
    return data


def redact(data, ext):
    """Allowlisted structure only. Never output source values, comments or JS."""
    try:
        source = data.decode("utf-8-sig", errors="strict")
    except UnicodeError:
        raise Stop("non-UTF-8 source; refusing incomplete/unsafe snapshot")
    if "\x00" in source:
        raise Stop("binary source; refusing incomplete/unsafe snapshot")
    lines = source.splitlines()
    out = ["# Surge safe structural snapshot v2 (NOT importable)", "# Source lines: " + str(len(lines))]
    if ext == ".js":
        return ("\n".join(out + ["# JavaScript content omitted"]) + "\n").encode()
    section = ""
    for raw in lines:
        line = raw.strip()
        if not line:
            out.append("")
            continue
        if line.startswith(("#", ";", "//")):
            out.append("# <redacted>")
            continue
        match = re.fullmatch(r"\[([^\]]+)\]", line)
        if match:
            section = SECTIONS.get(match[1].strip().lower(), "")
            out.append("[" + (section or "<redacted-section>") + "]")
            continue
        key, sep, value = line.partition("=")
        value_type = value.split(",", 1)[0].strip().lower()
        if sep and section in ("Proxy", "Proxy Group"):
            types = PROTOCOLS if section == "Proxy" else GROUPS
            marker = value_type if value_type in types else "<redacted-type>"
            out.append("<redacted-name> = " + marker + ", <redacted>")
        elif section == "Rule" or ext in (".list", ".txt"):
            kind = line.split(",", 1)[0].strip().upper()
            out.append(kind + ",<redacted>" if kind in RULE_KINDS else "<redacted>")
        elif sep and key.strip().lower() in SAFE_KEYS:
            out.append(key.strip().lower() + " = <redacted>")
        else:
            out.append("<redacted>")
    return ("\n".join(out) + "\n").encode()


def snapshot(src):
    files, issues = scan(src)
    if issues:
        kinds = sorted({kind for kind, _ in issues})
        raise Stop("incomplete source: " + "; ".join(kinds) + "; use --diagnose")
    result = {}
    for rel, st in sorted(files.items()):
        result[rel] = redact(checked_read(src / rel, st), Path(rel).suffix.lower())
    verify_source(src, files)
    return result, files


def verify_source(src, files):
    end, issues = scan(src)
    if issues or {k: identity(v) for k, v in end.items()} != {k: identity(v) for k, v in files.items()}:
        raise Stop("source inventory changed during snapshot; nothing should be committed")


def tracked(repo, dest, ref="HEAD"):
    raw = git(repo, "ls-tree", "-r", "-z", ref, "--", dest)[0]
    files = {}
    for item in raw.split(b"\0"):
        if not item:
            continue
        meta, path = item.split(b"\t", 1)
        mode, kind, oid = meta.split()
        name = os.fsdecode(path)
        if not name.startswith(dest + "/") or kind != b"blob" or mode not in (b"100644", b"100755"):
            raise Stop("destination contains unexpected tracked type")
        rel = name[len(dest) + 1:]
        if Path(rel).suffix.lower() not in EXTENSIONS:
            raise Stop("destination contains non-managed tracked files")
        files[rel] = oid.decode("ascii")
    return files


def plan(repo, old, new):
    added = set(new) - set(old)
    removed = set(old) - set(new)
    changed = {rel for rel in set(old) & set(new)
               if git(repo, "cat-file", "blob", old[rel])[0] != new[rel]}
    return added, changed, removed


def show_plan(added, changed, removed):
    print("Plan: +{} ~{} -{}".format(len(added), len(changed), len(removed)), flush=True)


def destination_guard(dest_path, old):
    if dest_path.is_symlink() or (dest_path.exists() and not dest_path.is_dir()):
        raise Stop("destination is not an ordinary directory")
    if not dest_path.exists():
        return
    existing = set()
    for base, dirs, names in os.walk(dest_path, followlinks=False, onerror=lambda e: (_ for _ in ()).throw(e)):
        for name in dirs:
            path = Path(base) / name
            if path.is_symlink():
                raise Stop("destination contains symlink")
        for name in names:
            path = Path(base) / name
            if not stat.S_ISREG(path.lstat().st_mode):
                raise Stop("destination contains non-regular files")
            existing.add(path.relative_to(dest_path).as_posix())
    if existing != set(old):
        raise Stop("destination has untracked/ignored/missing files; refusing replacement")


@contextlib.contextmanager
def lock(repo):
    common = Path(get(repo, "rev-parse", "--git-common-dir"))
    if not common.is_absolute():
        common = repo / common
    # Persistent lock inode: never unlink it (avoids lock-file replacement race).
    # flock is released by the kernel even after SIGKILL.
    fd = os.open(common / "surge-sync.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "rb+") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise Stop("invalid lock file")
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Stop("another surge-sync is running; retry later")
        yield


def upstream(repo):
    branch = get(repo, "symbolic-ref", "--short", "HEAD")
    remote = get(repo, "config", "--get", "branch." + branch + ".remote")
    target = get(repo, "config", "--get", "branch." + branch + ".merge")
    if not remote or remote == "." or remote.startswith("-") or not target.startswith("refs/heads/"):
        raise Stop("configure a normal remote branch upstream first")
    return remote, target


def check_remote(repo, head):
    remote, target = upstream(repo)
    git(repo, "fetch", "--no-tags", "--no-recurse-submodules", "--", remote, target)
    if get(repo, "rev-parse", "FETCH_HEAD") != head:
        raise Stop("local HEAD differs from remote; review and reconcile manually (no rebase/force push)")
    return remote, target


def apply(repo, src, dest, new, source_files, old, head):
    dest_path = repo / dest
    destination_guard(dest_path, old)
    if dirty(repo) or get(repo, "rev-parse", "HEAD") != head:
        raise Stop("worktree/index/HEAD changed; refusing replacement")
    gitdir = Path(get(repo, "rev-parse", "--absolute-git-dir"))
    if gitdir.stat().st_dev != repo.stat().st_dev:
        raise Stop("Git directory and worktree are on different filesystems")
    # A retained transaction means a previous rollback was interrupted. Don't
    # touch it automatically; it may contain the only copy of the old backup.
    if list(gitdir.glob("surge-sync-txn-*")):
        raise Stop("previous transaction directory exists in Git directory; recover manually")
    txn = Path(tempfile.mkdtemp(prefix="surge-sync-txn-", dir=gitdir))
    stage, previous = txn / "new", txn / "previous"
    committed = None
    had_dest = dest_path.exists()
    swapping = False
    preserve = False
    try:
        stage.mkdir()
        for rel, data in new.items():
            path = stage / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        verify_source(src, source_files)
        if dirty(repo) or get(repo, "rev-parse", "HEAD") != head:
            raise Stop("worktree/index/HEAD changed during staging")
        destination_guard(dest_path, old)
        swapping = True
        if had_dest:
            dest_path.rename(previous)
        stage.rename(dest_path)
        git(repo, "add", "-A", "--", dest)
        # Verify exact index snapshot, including absence of ignored/missing paths.
        raw = git(repo, "ls-files", "--stage", "-z", "--", dest)[0]
        seen = set()
        for item in raw.split(b"\0"):
            if not item:
                continue
            meta, path = item.split(b"\t", 1)
            mode, oid, index_stage = meta.split()
            rel = os.fsdecode(path)[len(dest) + 1:]
            if (mode not in (b"100644", b"100755") or index_stage != b"0"
                    or rel not in new or git(repo, "cat-file", "blob", oid.decode())[0] != new[rel]):
                raise Stop("staged snapshot failed verification")
            seen.add(rel)
        if seen != set(new):
            raise Stop("staged snapshot is missing files (possibly Git ignore rules)")
        cached = git(repo, "diff", "--cached", "--name-only", "-z")[0].split(b"\0")
        if any(p and not os.fsdecode(p).startswith(dest + "/") for p in cached):
            raise Stop("unrelated staged changes appeared; aborting")
        verify_source(src, source_files)
        git(repo, "commit", "--quiet", "-m", "Sync Surge redacted structural snapshots")
        # Detect a hook or unrelated concurrent Git operation changing the commit.
        new_head = get(repo, "rev-parse", "HEAD")
        if get(repo, "rev-parse", new_head + "^") != head:
            raise Stop("unexpected commit parent; do not push")
        actual = tracked(repo, dest, new_head)
        if set(actual) != set(new) or any(
                git(repo, "cat-file", "blob", actual[p])[0] != new[p] for p in new):
            raise Stop("committed snapshot differs from verified snapshot; do not push")
        changes = git(repo, "diff-tree", "--no-commit-id", "--name-only", "-r", "-z", "--no-renames", new_head)[0]
        if any(p and not os.fsdecode(p).startswith(dest + "/") for p in changes.split(b"\0")):
            raise Stop("commit contains unrelated changes; do not push")
        committed = new_head
    except BaseException:
        # If commit actually completed before a signal/error, retain the recovery
        # directory rather than resetting a newly created commit.
        if swapping:
            try:
                if get(repo, "rev-parse", "HEAD") != head:
                    preserve = True
                else:
                    if previous.exists():
                        if dest_path.exists():
                            shutil.rmtree(dest_path)
                        previous.rename(dest_path)
                    elif not had_dest and dest_path.exists():
                        shutil.rmtree(dest_path)
                    git(repo, "reset", "--quiet", "HEAD", "--", dest)
            except BaseException:
                preserve = True
        if preserve:
            print("Recovery required: retained surge-sync-txn-* in Git directory", file=sys.stderr)
        raise
    finally:
        if not preserve:
            shutil.rmtree(txn)
    if committed:
        print("Committed local snapshot", flush=True)
    return committed


def diagnose(repo, src, dest, profile, compare):
    files, issues = scan(src)
    print("Source metadata (local device view only):")
    for rel, st in sorted(files.items()):
        stamp = dt.datetime.fromtimestamp(st.st_mtime).astimezone().isoformat(timespec="seconds")
        print(json.dumps({"path": rel, "bytes": st.st_size, "modified": stamp}, ensure_ascii=False))
    for kind, rel in issues:
        print(json.dumps({"blocker": kind, "path": rel}, ensure_ascii=False))
    old = tracked(repo, dest)
    print("Tracked backup files:", len(old), "| missing locally:", len(set(old) - set(files)))
    print("Git worktree/index:", "dirty" if dirty(repo) else "clean")
    # Cached tracking ref only; never fetch from diagnostics.
    result, code = git(repo, "rev-list", "--left-right", "--count", "HEAD...@{u}", allowed=(0, 128))
    print("Ahead/behind cached upstream:", result.decode().strip() if code == 0 else "unavailable")
    if compare:
        if profile not in files or issues:
            raise Stop("cannot compare while selected source is unavailable/incomplete")
        other = Path(compare).expanduser()
        st = other.lstat()
        if not stat.S_ISREG(st.st_mode) or is_dataless(st) or not 0 < st.st_size <= MAX_FILE:
            raise Stop("comparison file is not a materialized regular file")
        # No bytes or hashes are emitted. Compare raw bytes, not redacted output.
        a = checked_read(src / profile, files[profile])
        b = checked_read(other, st)
        print("Raw profile comparison:", "IDENTICAL" if a == b else "DIFFERENT")
        if a != b:
            return 3
    return 2 if issues or set(old) - set(files) else 0


def main():
    if sys.version_info < (3, 8):
        raise Stop("Python 3.8+ required")
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true")
    mode.add_argument("--diagnose", action="store_true")
    parser.add_argument("--profile", default="𝕏.conf", help="relative Mac iCloud profile for comparison")
    parser.add_argument("--compare", help="local exported iPhone profile; only with --diagnose")
    args = parser.parse_args()
    if args.compare and not args.diagnose:
        raise Stop("--compare requires --diagnose")
    if any(name in os.environ for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES")):
        raise Stop("unset Git repository/index redirection environment variables")
    repo = Path(__file__).resolve().parent.parent
    if Path(get(repo, "rev-parse", "--show-toplevel")).resolve() != repo:
        raise Stop("script must reside in its Git repository")
    src = Path(os.environ.get("SURGE_SRC", str(Path.home() / "Library/Mobile Documents/iCloud~com~nssurge~inc/Documents"))).expanduser().absolute()
    dest = os.environ.get("SURGE_DEST", "Profiles")
    # Restrict overrides to designated managed snapshot directories.
    if not re.fullmatch(r"Profiles(?:-[A-Za-z0-9_-]+)?", dest):
        raise Stop("SURGE_DEST must be Profiles or Profiles-<name>")
    canonical_src = src.resolve()
    if canonical_src == repo or repo in canonical_src.parents or canonical_src in repo.parents:
        raise Stop("source and Git repository must be separate trees")
    if args.diagnose:
        return diagnose(repo, src, dest, args.profile, args.compare)
    if not flag("SURGE_REDACT", "1"):
        raise Stop("raw Git backup disabled; use a separately approved encrypted backup")
    dry_run = args.dry_run or flag("SURGE_DRY_RUN", "0")
    push = flag("SURGE_PUSH", "1")
    allow_delete = flag("SURGE_ALLOW_DELETE", "0")
    with contextlib.nullcontext() if dry_run else lock(repo):
        if not dry_run:
            gitdir = Path(get(repo, "rev-parse", "--absolute-git-dir"))
            if list(gitdir.glob("surge-sync-txn-*")):
                raise Stop("previous transaction directory exists in Git directory; recover manually")
            if dirty(repo):
                raise Stop("worktree/index not clean; commit/stash changes manually")
        elif dirty(repo):
            print("NOTE: worktree/index dirty; plan compares source with committed HEAD only")
        head = get(repo, "rev-parse", "HEAD")
        old = tracked(repo, dest)
        new, source_files = snapshot(src)
        added, changed, removed = plan(repo, old, new)
        show_plan(added, changed, removed)
        if removed and not allow_delete:
            raise Stop("existing backup files missing from source; deletion blocked (review --diagnose)")
        if dry_run:
            print("DRY RUN: no destination, index, lock, fetch, commit or push writes")
            return 0
        if not (added or changed or removed):
            print("No structural snapshot changes")
            # Detect an unpushed or diverged branch even when snapshot is unchanged.
            if push:
                check_remote(repo, head)
            return 0
        remote_target = check_remote(repo, head) if push else None
        commit = apply(repo, src, dest, new, source_files, old, head)
        if remote_target:
            try:
                remote, target = remote_target
                if get(repo, "rev-parse", "HEAD") != commit:
                    raise Stop("HEAD changed after verified commit")
                git(repo, "push", "--no-follow-tags", "--recurse-submodules=no", "--", remote, commit + ":" + target)
            except Stop:
                raise Stop("push failed; local commit retained; review branch before manual push")
            print("Pushed snapshot (non-force)")
    return 0


def interrupted(signum, frame):
    raise Stop("interrupted; transaction cleanup attempted")


if __name__ == "__main__":
    os.umask(0o077)
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    try:
        sys.exit(main())
    except (Stop, OSError, subprocess.SubprocessError) as exc:
        # OSError messages may include private filenames; avoid printing them.
        print("ERROR: " + (str(exc) if isinstance(exc, Stop) else type(exc).__name__), file=sys.stderr)
        sys.exit(1)
