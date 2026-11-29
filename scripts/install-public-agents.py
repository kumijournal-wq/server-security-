#!/usr/bin/env python3
"""Install this checkout's two user LaunchAgents on macOS."""
import argparse
import fcntl
import os
import plistlib
import re
import stat
import subprocess
import sys
import tempfile
from contextlib import nullcontext
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
LOGS = Path.home() / "Library" / "Logs" / "SiteSignal"
LAUNCHCTL = "/bin/launchctl"


def configurations(node, n8n):
    jobs = []
    for name, entry, schedule in (
        ("diagnostics", "start.mjs", {"StartInterval": 60}),
        ("publication", "quick-publication.mjs", {"KeepAlive": True, "ThrottleInterval": 30}),
    ):
        script = ROOT / "scripts" / entry
        if not script.is_file():
            raise ValueError(f"スクリプトを確認できません: {script}")
        environment = {
            "PATH": os.pathsep.join(dict.fromkeys([str(node.parent), str(n8n.parent),
                "/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"])),
            "SITE_CHECK_N8N_BIN": str(n8n),
            "SITE_CHECK_DNSSEC_RESOLVER": "cloudflare",
        }
        jobs.append({
            "Label": f"jp.sitesignal.{name}",
            # launchd opens stdio and enters this directory before Node starts.
            # The scripts resolve the checkout and runtime paths from import.meta.url.
            "WorkingDirectory": str(Path.home()),
            "ProgramArguments": [str(node), str(script)],
            "EnvironmentVariables": environment,
            "StandardOutPath": str(LOGS / f"launchd-{name}.out.log"),
            "StandardErrorPath": str(LOGS / f"launchd-{name}.err.log"),
            "Umask": 0o077,
            "RunAtLoad": True,
            # An external volume may be mounted after login.
            "StartOnMount": True,
            **schedule,
        })
    return jobs


def loaded_from(domain, job, path):
    target = domain + "/" + job["Label"]
    result = subprocess.run([LAUNCHCTL, "print", target], capture_output=True, text=True)
    if result.returncode:
        if "Could not find service" in result.stderr:
            return False
        raise ValueError(result.stderr.strip() or f"{target} の登録状態を取得できません。")
    # A launchd label is shared across the user's session, even across repositories.
    lines = {line.strip() for line in result.stdout.splitlines()}
    working_dirs = {f"working directory = {ROOT}", f"working directory = {job['WorkingDirectory']}"}
    if (f"path = {path}" not in lines or not lines.intersection(working_dirs)
            or job["ProgramArguments"][1] not in lines):
        raise ValueError(f"{target} は別の設定で登録されています。")
    return True


def inspect_job(directory, domain, job):
    path = directory / (job["Label"] + ".plist")
    existing = None
    if path.is_symlink():
        raise ValueError(f"シンボリックリンクが既にあります: {path}")
    if path.exists():
        info = path.stat()
        if info.st_uid != os.getuid() or not stat.S_ISREG(info.st_mode):
            raise ValueError(f"所有者またはファイル種別が異なります: {path}")
        with path.open("rb") as stream:
            existing = plistlib.load(stream)
        args = existing.get("ProgramArguments", []) if isinstance(existing, dict) else []
        if (not isinstance(args, list) or len(args) != 2 or args[1] != job["ProgramArguments"][1]
                or existing.get("Program", args[0]) != args[0]
                or existing.get("WorkingDirectory") not in {str(ROOT), job["WorkingDirectory"]}
                or existing.get("Label") != job["Label"]):
            raise ValueError(f"別のプロジェクトの設定が既にあります: {path}")
    loaded = loaded_from(domain, job, path)
    if loaded and existing is None:
        raise ValueError(f"登録済みジョブの元のplistが見つかりません: {path}")
    return path, existing, loaded


def write_plist(path, job):
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix="." + path.name, delete=False) as stream:
        temp_path = Path(stream.name)
        try:
            plistlib.dump(job, stream)
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(temp_path, path)
        finally:
            temp_path.unlink(missing_ok=True)


def private_append(path):
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    stream = os.fdopen(fd, "a")
    try:
        info = os.fstat(fd)
        if info.st_uid != os.getuid() or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError(f"専用ファイルの所有者または種類が異なります: {path}")
        os.fchmod(fd, 0o600)
        return stream
    except BaseException:
        stream.close()
        raise


def install(jobs, directory, domain, reload, dry_run):
    # Inspect both labels before changing either file or registration.
    plan = []
    for job in jobs:
        path, existing, loaded = inspect_job(directory, domain, job)
        changed = existing != job
        if existing is not None and changed and loaded and not reload and not dry_run:
            raise ValueError(f"{job['Label']} の稼働設定に変更があります。反映には --reload を指定してください。")
        action = "再登録" if loaded and changed else "稼働設定を維持" if loaded else "登録"
        print(f"{job['Label']}  {action}", flush=True)
        plan.append((job, path, changed, loaded))
    if dry_run:
        return
    # launchd must be able to open both log paths before it execs Node.
    for job in jobs:
        for key in ("StandardOutPath", "StandardErrorPath"):
            private_append(job[key]).close()
    for job, path, changed, loaded in plan:
        if loaded and changed:
            subprocess.run([LAUNCHCTL, "bootout", domain + "/" + job["Label"]], check=True)
        if changed:
            write_plist(path, job)
        else:
            # Normalize permissions even when the content is already current.
            path.chmod(0o600)
        if changed or not loaded:
            subprocess.run([LAUNCHCTL, "bootstrap", domain, str(path)], check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--node", required=True, type=Path, help="Node.js 24以降の実行ファイルの絶対パス")
    parser.add_argument("--n8n", required=True, type=Path, help="n8n CLIの絶対パス")
    parser.add_argument("--reload", action="store_true", help="設定に変更がある同一案件のジョブを再登録")
    parser.add_argument("--dry-run", action="store_true", help="ファイルやサービスを変更せず導入予定を確認")
    args = parser.parse_args()
    if sys.platform != "darwin" or os.getuid() == 0:
        parser.error("macOSにログインした一般ユーザーで実行してください。")
    for path in (args.node, args.n8n):
        if not path.is_absolute() or not path.is_file():
            parser.error(f"実在するファイルの絶対パスを指定してください: {path}")
    node, n8n = args.node.resolve(), args.n8n.resolve()
    version = subprocess.check_output([str(node), "--version"], text=True).strip()
    if not re.fullmatch(r"v\d+\.\d+\.\d+.*", version) or int(version.split(".")[0][1:]) < 24:
        parser.error("Node.js 24以降を指定してください。")
    jobs = configurations(node, n8n)
    directory = Path.home() / "Library" / "LaunchAgents"
    if directory.is_symlink() or (directory.exists() and directory.stat().st_uid != os.getuid()):
        parser.error(f"LaunchAgentsの保存先または所有者が異なります: {directory}")
    os.umask(0o077)
    if args.dry_run:
        lock = nullcontext()
    else:
        for owned_dir in (LOGS.parent, LOGS):
            if owned_dir.is_symlink() or (owned_dir.exists() and owned_dir.stat().st_uid != os.getuid()):
                parser.error(f"ログの保存先または所有者が異なります: {owned_dir}")
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        LOGS.mkdir(mode=0o700, parents=True, exist_ok=True)
        LOGS.chmod(0o700)
        lock = private_append(LOGS / "install-agents.lock")
    with lock as handle:
        if handle:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        install(jobs, directory, f"gui/{os.getuid()}", args.reload, args.dry_run)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, plistlib.InvalidFileException, subprocess.CalledProcessError) as exc:
        sys.exit(str(exc))
