#!/usr/bin/env python3
"""diff-coverage.py — enforces changed-lines coverage, SMPP server coverage (>= 92%),
and overall workspace coverage ratchet from a single cargo-llvm-cov LCOV file.

Exit codes:
  0  all requested gates satisfied
  1  one or more coverage thresholds missed
  2  scanner / input / git error (never treated as clean)
"""

import argparse
import os
import re
import subprocess
import sys
from collections import defaultdict


def bail(msg: str) -> None:
    print(f"diff-coverage: ERROR: {msg}", file=sys.stderr)
    sys.exit(2)


def run_git(args: list[str], allow_diff_exit: bool = False) -> str:
    p = subprocess.run(["git", *args], capture_output=True, text=True)
    if p.returncode == 0 or (allow_diff_exit and p.returncode == 1):
        return p.stdout
    bail(f"git {' '.join(args)} failed (exit {p.returncode}): {p.stderr.strip()}")
    return ""


def resolve_base(explicit: str | None) -> str:
    if explicit:
        return explicit
    for cand in ("origin/main", "main"):
        p = subprocess.run(["git", "rev-parse", "--verify", cand], capture_output=True, text=True)
        if p.returncode == 0:
            return cand
    bail("could not resolve default base ref (tried origin/main, main)")
    return ""


def parse_lcov(path: str, repo_root: str) -> dict[str, dict[int, int]]:
    if not os.path.isfile(path):
        bail(f"LCOV file not found: {path}")
    if os.path.getsize(path) == 0:
        bail(f"LCOV file is empty: {path}")

    root_prefix = os.path.realpath(repo_root).replace("\\", "/").rstrip("/") + "/"
    files: dict[str, dict[int, int]] = defaultdict(dict)
    cur: str | None = None

    with open(path, "r", encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if line.startswith("SF:"):
                sf = line[3:].replace("\\", "/")
                if sf.startswith(root_prefix):
                    sf = sf[len(root_prefix) :]
                else:
                    # Fallback for symlinked or relative paths
                    m = re.search(r"(crates/.+)$", sf)
                    if m:
                        sf = m.group(1)
                cur = sf
            elif cur and line.startswith("DA:"):
                parts = line[3:].split(",")
                if len(parts) < 2:
                    continue
                ln, hits = int(parts[0]), int(parts[1])
                files[cur][ln] = files[cur].get(ln, 0) + hits

    if not files:
        bail(f"LCOV file contained zero coverage records: {path}")
    return files


def is_prod_rust_source(relpath: str) -> bool:
    if not (relpath.startswith("crates/") and "/src/" in relpath and relpath.endswith(".rs")):
        return False
    base = os.path.basename(relpath)
    if base == "tests.rs" or base.endswith("_tests.rs") or base.endswith("_test.rs"):
        return False
    return True


def collect_changed_lines(merge_base: str) -> dict[str, set[int]]:
    diff = run_git(["diff", "--unified=0", merge_base, "--", "crates/"])
    untracked = run_git(["ls-files", "--others", "--exclude-standard", "--", "crates/"])
    for uf in [x for x in untracked.splitlines() if x.strip()]:
        diff += "\n" + run_git(["diff", "--no-index", "--unified=0", "/dev/null", uf], allow_diff_exit=True)

    changed: dict[str, set[int]] = defaultdict(set)
    cur_file = ""
    in_header = False
    new_line = 0

    for line in diff.splitlines():
        if line.startswith("diff "):
            in_header = True
        elif line.startswith("@@"):
            in_header = False
            m = re.match(r"^@@ -\d+(?:,\d+)? \+(\d+)", line)
            if m:
                new_line = int(m.group(1))
        elif in_header:
            if line.startswith("+++ "):
                raw_path = line[4:].strip()
                cur_file = "" if raw_path == "/dev/null" else re.sub(r"^[ab]/", "", raw_path)
        elif line.startswith("+"):
            if cur_file:
                changed[cur_file].add(new_line)
            new_line += 1
        elif line.startswith(" "):
            new_line += 1
    return changed


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--lcov", required=True, help="Path to cargo-llvm-cov LCOV file")
    ap.add_argument("--base", default=None, help="Git base ref (default: origin/main or main)")
    ap.add_argument("--changed-min", type=float, default=80.0, help="Min coverage %% on changed Rust lines")
    ap.add_argument("--smpp-server-min", type=float, default=92.0, help="Min coverage %% on smsg-smpp/src/session/server/")
    ap.add_argument("--require-smpp-server", action="store_true", help="Fail if SMPP server files are absent from LCOV")
    ap.add_argument("--workspace-min", type=float, default=None, help="Optional workspace-wide ratchet minimum %%")
    args = ap.parse_args()

    repo_root = run_git(["rev-parse", "--show-toplevel"]).strip()
    os.chdir(repo_root)
    base = resolve_base(args.base)
    merge_base = run_git(["merge-base", base, "HEAD"]).strip()

    lcov = parse_lcov(args.lcov, repo_root)
    failed = False

    # 1. Changed Rust lines coverage
    changed = collect_changed_lines(merge_base)
    chg_covered = 0
    chg_total = 0
    uncovered: list[str] = []

    for relpath, lines in sorted(changed.items()):
        if not is_prod_rust_source(relpath):
            continue
        file_cov = lcov.get(relpath)
        if not file_cov:
            continue
        for ln in sorted(lines):
            if ln in file_cov:
                chg_total += 1
                if file_cov[ln] > 0:
                    chg_covered += 1
                else:
                    uncovered.append(f"{relpath}:{ln}")

    if chg_total == 0:
        print("diff-coverage: changed Rust lines = N/A (0 instrumented changed lines)")
    else:
        pct = (chg_covered / chg_total) * 100.0
        print(f"diff-coverage: changed Rust lines = {chg_covered}/{chg_total} ({pct:.2f}%, required >= {args.changed_min:.1f}%)")
        if pct < args.changed_min:
            failed = True
            print("  Uncovered changed lines (first 25):", file=sys.stderr)
            for loc in uncovered[:25]:
                print(f"    {loc}", file=sys.stderr)

    # 2. SMPP server coverage gate (>= 92.0%)
    smpp_files = {k: v for k, v in lcov.items() if "crates/smsg-smpp/src/session/server/" in k}
    if smpp_files:
        s_cov = sum(1 for lm in smpp_files.values() for h in lm.values() if h > 0)
        s_tot = sum(len(lm) for lm in smpp_files.values())
        s_pct = (s_cov / s_tot) * 100.0 if s_tot else 0.0
        print(f"diff-coverage: smsg-smpp/src/session/server/ = {s_cov}/{s_tot} ({s_pct:.2f}%, required >= {args.smpp_server_min:.1f}%)")
        if s_pct < args.smpp_server_min:
            failed = True
            print(f"  FAIL: SMPP server coverage {s_pct:.2f}% < {args.smpp_server_min:.1f}%", file=sys.stderr)
    elif args.require_smpp_server:
        bail("no LCOV entries found for crates/smsg-smpp/src/session/server/")

    # 3. Optional workspace-wide ratchet
    if args.workspace_min is not None:
        ws_files = {k: v for k, v in lcov.items() if is_prod_rust_source(k)}
        if not ws_files:
            bail("no workspace Rust source files found in LCOV")
        w_cov = sum(1 for lm in ws_files.values() for h in lm.values() if h > 0)
        w_tot = sum(len(lm) for lm in ws_files.values())
        w_pct = (w_cov / w_tot) * 100.0 if w_tot else 0.0
        print(f"diff-coverage: workspace Rust src = {w_cov}/{w_tot} ({w_pct:.2f}%, ratchet >= {args.workspace_min:.1f}%)")
        if w_pct < args.workspace_min:
            failed = True
            print(f"  FAIL: workspace coverage {w_pct:.2f}% fell below ratchet {args.workspace_min:.1f}%", file=sys.stderr)

    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
