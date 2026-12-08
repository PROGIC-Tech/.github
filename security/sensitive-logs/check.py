import argparse
from collections import Counter
import json
import os
from pathlib import Path, PurePosixPath
import subprocess
import sys
from tempfile import TemporaryDirectory


POLICY = Path(__file__).resolve().parent
IMAGE = "semgrep/semgrep@sha256:6b9720fe4840fd9469f9189ce61a8cfa5ff6200c786e7ef5a822c3ec58f880c8"
SUFFIXES = {".java", ".kt", ".kts", ".js", ".jsx", ".mjs", ".cjs", ".ts",
            ".tsx", ".mts", ".cts", ".py", ".cs", ".go"}
SCAN_SUFFIX = {".kts": ".kt", ".mjs": ".js", ".cjs": ".js", ".mts": ".ts", ".cts": ".ts"}
REMEDIATION = "Remova a credencial ou o objeto sensível. Registre só o evento e metadados seguros."


def git(repo, *args):
    return subprocess.run(
        ["git", "-C", repo, *args], capture_output=True, check=True
    ).stdout


def changed_blobs(repo, base, head):
    fields = iter(git(repo, "diff", "--raw", "-z", "--no-abbrev",
                      "--find-renames", "--diff-filter=AMRT", base, head, "--").split(b"\0"))
    for header in fields:
        if not header:
            break
        old_mode, mode, old_blob, blob, status = header.split()
        old_name = name = next(fields).decode("utf-8", errors="replace")
        if status.startswith(b"R"):
            name = next(fields).decode("utf-8", errors="replace")
        suffix = PurePosixPath(name).suffix.lower()
        if mode.startswith(b"100") and suffix in SUFFIXES:
            # A rename keeps its baseline. A file promoted from an unsupported
            # format is checked as new source code.
            if not old_mode.startswith(b":100") or PurePosixPath(old_name).suffix.lower() not in SUFFIXES:
                old_blob = None
            yield name, suffix, old_blob, blob


def scan(root):
    # Linux bind mounts retain the runner's ownership. Use that UID so the
    # scanner can read the private snapshot without granting extra capabilities.
    container_user = ["--user", f"{os.getuid()}:{os.getgid()}"] if os.name == "posix" else []
    result = subprocess.run(
        ["docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL",
         "--security-opt", "no-new-privileges", "--workdir", "/src",
         "--env", "HOME=/tmp", *container_user,
         "--mount", f"type=bind,src={root},dst=/src,readonly",
         "--mount", f"type=bind,src={POLICY / 'rules.yml'},dst=/rules.yml,readonly",
         IMAGE, "semgrep", "scan", "--config", "/rules.yml", "--json",
         "--metrics=off", "--disable-version-check", "--disable-nosem",
         "--no-git-ignore", "--max-target-bytes=0", "/src"],
        capture_output=True, check=False,
    )
    if result.returncode:
        raise RuntimeError(f"Semgrep falhou com código {result.returncode}.")
    report = json.loads(result.stdout)
    # Source fragments can appear in the engine diagnostics. Keep them out of CI.
    if report["errors"]:
        raise RuntimeError(f"Semgrep não concluiu a análise ({len(report['errors'])} erro(s)).")
    scanned = {PurePosixPath(path).as_posix().removeprefix("/src/") for path in report["paths"]["scanned"]}
    expected = {path.relative_to(root).as_posix() for path in root.glob("*/*")}
    if expected - scanned:
        raise RuntimeError(f"Semgrep ignorou {len(expected - scanned)} arquivo(s) com extensão coberta.")
    return report["results"]


def diagnostic_path(path):
    # GitHub Actions interprets percent escapes and workflow commands on stdout.
    return path.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A").replace(":", "%3A").replace(",", "%2C")


def check(repo, base, head):
    files = list(changed_blobs(repo, base, head))
    if not files:
        print("Nenhum arquivo alterado nas linguagens cobertas pelo check.")
        return 0

    with TemporaryDirectory(prefix="sensitive-logs-") as directory:
        root = Path(directory)
        original_paths = {}
        for snapshot in ("base", "head"):
            (root / snapshot).mkdir()

        for index, (name, suffix, old_blob, blob) in enumerate(files):
            scan_name = f"{index}{SCAN_SUFFIX.get(suffix, suffix)}"
            original_paths[scan_name] = name
            # Write Git blobs as plain files under neutral names. Repository
            # symlinks, attributes, ignores and configuration never reach the scanner.
            (root / "head" / scan_name).write_bytes(git(repo, "cat-file", "blob", blob.decode()))
            if old_blob:
                (root / "base" / scan_name).write_bytes(git(repo, "cat-file", "blob", old_blob.decode()))

        existing = Counter()
        candidate = []
        for finding in scan(root):
            snapshot, scan_name = PurePosixPath(finding["path"]).parts[-2:]
            start, end = finding["start"], finding["end"]
            source = (root / snapshot / scan_name).read_bytes()
            # Compare occurrences per file and rule. Line movement is immaterial,
            # while a second copy of an existing unsafe log is still a regression.
            fingerprint = (scan_name, finding["check_id"], source[start["offset"]:end["offset"]])
            if snapshot == "base":
                existing[fingerprint] += 1
            else:
                candidate.append((original_paths[scan_name], start["line"], fingerprint))

    blocked = set()
    for path, line, fingerprint in sorted(candidate):
        if existing[fingerprint]:
            existing[fingerprint] -= 1
        else:
            blocked.add((path, line))

    for path, line in sorted(blocked):
        print(f"::error file={diagnostic_path(path)},line={line}::{REMEDIATION}")
    print(f"{len(files)} arquivo(s) analisado(s). {len(blocked)} novo(s) ponto(s) de log sensível.")
    return int(bool(blocked))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", required=True)
    parser.add_argument("--base", required=True)
    parser.add_argument("--head", required=True)
    parser.add_argument("--expected-pr-head")
    args = parser.parse_args()
    try:
        base = git(args.repo, "rev-parse", "--verify", f"{args.base}^{{commit}}").decode().strip()
        head = git(args.repo, "rev-parse", "--verify", f"{args.head}^{{commit}}").decode().strip()
        if args.expected_pr_head:
            parents = git(args.repo, "show", "-s", "--format=%P", head).decode().split()
            if parents != [base, args.expected_pr_head]:
                raise RuntimeError("O commit de merge mudou. Atualize ou execute novamente o check.")
        return check(args.repo, base, head)
    except RuntimeError as exc:
        print(str(exc), file=sys.stderr)
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError):
        print("Falha ao preparar ou analisar os arquivos do Git.", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
