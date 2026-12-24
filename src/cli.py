"""Scan files or the Git index without starting the API or writing a database."""

import argparse
import os
import subprocess
import sys
from fnmatch import fnmatchcase
from pathlib import Path

from src.scanner import scan_text


def git(*args):
    return subprocess.run(["git", *args], capture_output=True, check=True).stdout


def load_patterns(staged):
    path = ".leakguardignore"
    if staged:
        # Use the policy that will actually be committed, even with partial staging.
        if not git("ls-files", "--cached", "--", path):
            return []
        data = git("cat-file", "blob", ":" + path)
    elif Path(path).is_file():
        data = Path(path).read_bytes()
    else:
        return []
    lines = data.decode("utf-8").splitlines()
    return [s.strip() for s in lines if s.strip() and not s.lstrip().startswith("#")]


def staged_paths():
    names = git("diff", "--cached", "--name-only", "--no-renames", "--diff-filter=ACMT", "-z")
    return [os.fsdecode(p) for p in names.split(b"\0") if p]


def main(argv=None):
    parser = argparse.ArgumentParser(description="Scan text files for suspected credentials.")
    parser.add_argument(
        "--staged", action="store_true", help="check the exact staged file contents"
    )
    parser.add_argument("files", nargs="*", help="one or more text files")
    args = parser.parse_args(argv)
    if args.staged == bool(args.files):
        parser.error("choose either --staged or one or more file paths")

    critical = findings = scanned = skipped = 0
    try:
        if args.staged:
            os.chdir(os.fsdecode(git("rev-parse", "--show-toplevel").rstrip(b"\n")))
        patterns = load_patterns(args.staged)
        paths = staged_paths() if args.staged else args.files
        for path in paths:
            name = os.path.relpath(path)
            if any(fnmatchcase(name, pattern) for pattern in patterns):
                skipped += 1
                continue
            if args.staged:
                # A gitlink points to a submodule commit and has no staged file body.
                if git("ls-files", "--stage", "--", path).startswith(b"160000 "):
                    skipped += 1
                    continue
                data = git("cat-file", "blob", ":" + path)
            else:
                data = Path(path).read_bytes()
            if b"\0" in data:
                skipped += 1
                continue
            scanned += 1
            for hit in scan_text(data.decode("utf-8", errors="replace")):
                findings += 1
                critical += hit["severity"] == "CRITICAL"
                print(
                    f"{name!r}:{hit['line']} {hit['severity']} {hit['rule']} {hit['masked_value']}"
                )
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"LeakGuard could not finish the scan ({exc}).", file=sys.stderr)
        return 2

    print(
        f"Scanned {scanned} files, skipped {skipped}. Found {findings} signals, {critical} critical."
    )
    if critical:
        print("Critical finding. Remove the suspected credential and stage the corrected file.")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
