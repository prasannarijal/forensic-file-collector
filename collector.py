"""
Forensic File Collector & Integrity Verifier

A command-line utility for defensible digital evidence collection, hash
manifest generation, and integrity verification. Recursively catalogs files
in a target directory, extracts filesystem metadata in UTC, computes SHA-256
hashes, logs results and audit runs to SQLite, and exports a CSV manifest.

Usage:
    python3 collector.py collect <target_dir> --operator "Name" --case "CASE-001"
    python3 collector.py verify <target_dir> --operator "Name"
"""

import argparse
import csv
import hashlib
import os
import sqlite3
import sys
from datetime import datetime, timezone

DB_NAME = "evidence.db"
CSV_NAME = "evidence_manifest.csv"


def compute_sha256(file_path):
    """Calculate the SHA-256 hash of a file in 64KB chunks."""
    sha256 = hashlib.sha256()
    with open(file_path, "rb") as f:
        while chunk := f.read(65536):
            sha256.update(chunk)
    return sha256.hexdigest()


def init_db(db_path):
    """Initialize the SQLite database with evidence and audit-run tables."""
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS evidence (
            file_path TEXT PRIMARY KEY,
            file_size INTEGER,
            extension TEXT,
            modified_utc TEXT,
            sha256_hash TEXT,
            status TEXT,
            collected_utc TEXT
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            mode TEXT,
            operator TEXT,
            case_id TEXT,
            target_dir TEXT,
            run_utc TEXT,
            summary TEXT
        )
    """)
    conn.commit()
    return conn


def scan_directory(target_dir):
    """
    Recursively scan target_dir and extract metadata + SHA-256 hashes.

    Returns (records_dict, skipped_list). Unreadable files and directories
    are logged with an UNREADABLE status rather than crashing or vanishing.
    Symlinks are skipped and logged to avoid hashing files outside target_dir.
    """
    records = {}
    skipped = []
    collected_utc = datetime.now(timezone.utc).isoformat()

    tool_outputs = {os.path.abspath(DB_NAME), os.path.abspath(CSV_NAME)}
    abs_db_dir = os.path.dirname(os.path.abspath(DB_NAME))

    def on_walk_error(err):
        rel_err_path = os.path.relpath(err.filename, target_dir)
        records[rel_err_path] = {
            "file_path": rel_err_path,
            "file_size": None,
            "extension": "<dir>",
            "modified_utc": None,
            "sha256_hash": None,
            "status": f"UNREADABLE DIR: {err.strerror or err}",
            "collected_utc": collected_utc,
        }

    for root, _, files in os.walk(target_dir, onerror=on_walk_error):
        for filename in files:
            full_path = os.path.join(root, filename)
            abs_path = os.path.abspath(full_path)
            rel_path = os.path.relpath(full_path, target_dir)

            # Skip the tool's own outputs and archived DB backups
            if abs_path in tool_outputs or (
                os.path.dirname(abs_path) == abs_db_dir
                and filename.startswith(f"{DB_NAME}.bak-")
            ):
                skipped.append((rel_path, "Tool output/backup file"))
                continue

            if filename == ".DS_Store":
                skipped.append((rel_path, "macOS Finder metadata"))
                continue

            if os.path.islink(full_path):
                skipped.append((rel_path, "Symlink (not followed)"))
                continue

            ext = os.path.splitext(filename)[1].lower() or "none"

            try:
                stat = os.stat(full_path)
                file_hash = compute_sha256(full_path)
                records[rel_path] = {
                    "file_path": rel_path,
                    "file_size": stat.st_size,
                    "extension": ext,
                    "modified_utc": datetime.fromtimestamp(
                        stat.st_mtime, tz=timezone.utc
                    ).isoformat(),
                    "sha256_hash": file_hash,
                    "status": "OK",
                    "collected_utc": collected_utc,
                }
            except OSError as e:
                records[rel_path] = {
                    "file_path": rel_path,
                    "file_size": None,
                    "extension": ext,
                    "modified_utc": None,
                    "sha256_hash": None,
                    "status": f"UNREADABLE: {e.strerror or e}",
                    "collected_utc": collected_utc,
                }

    return records, skipped


def collect_evidence(target_dir, operator, case_id, force):
    """Collect baseline evidence, archive any prior DB on --force, and export CSV."""
    db_exists = os.path.exists(DB_NAME)
    if db_exists and not force:
        print(
            f"Error: '{DB_NAME}' already exists. Refusing to overwrite existing "
            "baseline. Pass --force to archive it and create a new baseline."
        )
        sys.exit(1)

    # Scan first so an interrupted run never destroys the existing baseline
    records, skipped = scan_directory(target_dir)
    now_utc = datetime.now(timezone.utc)
    run_utc = now_utc.isoformat()
    abs_target = os.path.abspath(target_dir)

    backup_name = None
    if db_exists and force:
        stamp = now_utc.strftime("%Y%m%dT%H%M%SZ")
        backup_name = f"{DB_NAME}.bak-{stamp}"
        os.rename(DB_NAME, backup_name)

    with open(CSV_NAME, "w", newline="", encoding="utf-8") as csvfile:
        fieldnames = [
            "file_path",
            "file_size",
            "extension",
            "modified_utc",
            "sha256_hash",
            "status",
            "collected_utc",
        ]
        writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
        writer.writeheader()
        for data in records.values():
            writer.writerow(data)

    manifest_hash = compute_sha256(CSV_NAME)

    conn = init_db(DB_NAME)
    cursor = conn.cursor()

    for data in records.values():
        cursor.execute(
            """
            INSERT INTO evidence (
                file_path, file_size, extension, modified_utc,
                sha256_hash, status, collected_utc
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                data["file_path"],
                data["file_size"],
                data["extension"],
                data["modified_utc"],
                data["sha256_hash"],
                data["status"],
                data["collected_utc"],
            ),
        )

    unreadable_count = sum(1 for r in records.values() if r["status"] != "OK")
    summary = (
        f"Collected {len(records)} items ({unreadable_count} unreadable, "
        f"{len(skipped)} skipped) | Manifest SHA-256: {manifest_hash}"
    )

    cursor.execute(
        """
        INSERT INTO runs (mode, operator, case_id, target_dir, run_utc, summary)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        ("collect", operator, case_id, abs_target, run_utc, summary),
    )
    conn.commit()
    conn.close()

    print(f"[COLLECTED] {len(records)} items ({unreadable_count} unreadable, {len(skipped)} skipped).")
    print(f"  Operator:        {operator} | Case: {case_id}")
    print(f"  Outputs:         {DB_NAME}, {CSV_NAME}")
    print(f"  Manifest SHA256: {manifest_hash}")
    if backup_name:
        print(f"  Prior DB saved:  {backup_name}")
    for path, reason in skipped:
        print(f"  SKIPPED:         {path} ({reason})")


def verify_evidence(target_dir, operator):
    """Compare current directory state against the SQLite baseline."""
    if not os.path.exists(DB_NAME):
        print(f"Error: '{DB_NAME}' not found. Run 'collect' first.")
        sys.exit(1)

    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    cursor.execute(
        "SELECT case_id, target_dir FROM runs WHERE mode = 'collect' ORDER BY id DESC LIMIT 1"
    )
    last_collect = cursor.fetchone()
    case_id = last_collect[0] if last_collect else "UNASSIGNED"
    abs_target = os.path.abspath(target_dir)

    if last_collect and last_collect[1] != abs_target:
        print(
            f"[WARNING] Target directory differs from baseline:\n"
            f"  Baseline: {last_collect[1]}\n"
            f"  Current:  {abs_target}"
        )

    cursor.execute("SELECT file_path, sha256_hash, status FROM evidence")
    baseline = {row[0]: {"hash": row[1], "status": row[2]} for row in cursor.fetchall()}

    current, skipped = scan_directory(target_dir)

    modified = []
    now_readable = []
    deleted = {}
    added = {}
    unreadable = []

    for path, base in baseline.items():
        if path not in current:
            deleted[path] = base["hash"]
        elif current[path]["status"] != "OK":
            unreadable.append((path, current[path]["status"]))
        elif base["status"] != "OK":
            now_readable.append((path, current[path]["sha256_hash"]))
        elif current[path]["sha256_hash"] != base["hash"]:
            modified.append((path, base["hash"], current[path]["sha256_hash"]))

    for path, cur in current.items():
        if path not in baseline:
            if cur["status"] != "OK":
                unreadable.append((path, cur["status"]))
            else:
                added[path] = cur["sha256_hash"]

    # Match deleted and added files by hash to identify renames/moves
    renamed = []
    for add_path, add_hash in list(added.items()):
        if add_hash is None:
            continue
        for del_path, del_hash in list(deleted.items()):
            if del_hash == add_hash:
                renamed.append((del_path, add_path, add_hash))
                del deleted[del_path]
                del added[add_path]
                break

    has_issues = bool(modified or now_readable or deleted or added or renamed or unreadable)
    run_utc = datetime.now(timezone.utc).isoformat()

    if not has_issues:
        summary = f"Verified {len(baseline)} items: 0 discrepancies"
        print(f"[INTEGRITY VERIFIED] {summary}.")
    else:
        summary = (
            f"Discrepancies found: {len(modified)} modified, {len(now_readable)} now_readable, "
            f"{len(deleted)} deleted, {len(added)} added, {len(renamed)} renamed, "
            f"{len(unreadable)} unreadable"
        )
        print(f"[ALERT] {summary}:")
        for path, old_h, new_h in modified:
            print(f"  MODIFIED:     {path}\n    Old SHA-256: {old_h}\n    New SHA-256: {new_h}")
        for path, new_h in now_readable:
            print(f"  NOW READABLE: {path} (was unreadable in baseline)\n    SHA-256: {new_h}")
        for old_p, new_p, h in renamed:
            print(f"  RENAMED:      {old_p} -> {new_p}\n    SHA-256: {h}")
        for path in deleted:
            print(f"  DELETED:      {path}")
        for path in added:
            print(f"  ADDED:        {path}")
        for path, err in unreadable:
            print(f"  UNREADABLE:   {path} ({err})")

    for path, reason in skipped:
        print(f"  SKIPPED:      {path} ({reason})")

    cursor.execute(
        """
        INSERT INTO runs (mode, operator, case_id, target_dir, run_utc, summary)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        ("verify", operator, case_id, abs_target, run_utc, summary),
    )
    conn.commit()
    conn.close()

    if has_issues:
        sys.exit(1)


def main():
    """Parse CLI arguments and route execution to collect or verify mode."""
    parser = argparse.ArgumentParser(
        description="Forensic File Collector & Integrity Verifier"
    )
    parser.add_argument(
        "mode",
        choices=["collect", "verify"],
        help="Operation mode: 'collect' creates a baseline; 'verify' checks integrity",
    )
    parser.add_argument("target_dir", help="Path to the target evidence directory")
    parser.add_argument(
        "--operator", required=True, help="Name of the examiner running the tool"
    )
    parser.add_argument(
        "--case", help="Case identifier for audit logging (required for collect)"
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Archive existing evidence.db before creating a new baseline",
    )
    args = parser.parse_args()

    if not os.path.isdir(args.target_dir):
        print(f"Error: '{args.target_dir}' is not a valid directory.")
        sys.exit(1)

    if args.mode == "collect":
        if not args.case:
            parser.error("--case is required when running in 'collect' mode.")
        collect_evidence(args.target_dir, args.operator, args.case, args.force)
    elif args.mode == "verify":
        verify_evidence(args.target_dir, args.operator)


if __name__ == "__main__":
    main()
    