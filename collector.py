"""
Forensic File Collector & Chain-of-Custody Verifier

A command-line utility for defensible digital evidence collection and integrity
verification. Recursively catalogs files in a target directory, extracts key
forensic metadata in UTC, computes SHA-256 hashes, logs results to a SQLite
database, and exports a CSV chain-of-custody report.

Usage:
    python3 collector.py collect <target_directory>
    python3 collector.py verify <target_directory>
"""

import argparse
import csv
import hashlib
import os
import sqlite3
from datetime import datetime, timezone

# Default output filenames for the forensic baseline database and audit report
DB_NAME = "evidence.db"
CSV_NAME = "chain_of_custody.csv"


def compute_sha256(file_path):
    """
    Calculate the SHA-256 cryptographic hash of a file.

    Reads the file in 64KB binary chunks to support large files (e.g., disk
    images or archives) without exhausting system memory.
    """
    sha256 = hashlib.sha256()
    with open(file_path, "rb") as f:
        while chunk := f.read(65536):  # 64KB buffer
            sha256.update(chunk)
    return sha256.hexdigest()


def init_db(db_path):
    """Initialize the SQLite database and create the evidence table if needed."""
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS evidence (
            file_path TEXT PRIMARY KEY,
            file_size INTEGER,
            extension TEXT,
            modified_utc TEXT,
            sha256_hash TEXT,
            collected_utc TEXT
        )
    """)
    conn.commit()
    return conn


def scan_directory(target_dir):
    """
    Recursively scan target_dir and extract metadata and SHA-256 hashes.

    All timestamps are normalized to UTC (ISO 8601) to ensure consistent
    forensic timelines across different time zones.
    """
    records = {}
    collected_utc = datetime.now(timezone.utc).isoformat()

    for root, _, files in os.walk(target_dir):
        for filename in files:
            # Skip macOS Finder metadata files to avoid false tampering alerts
            if filename == ".DS_Store":
                continue

            full_path = os.path.join(root, filename)
            # Store relative paths so verification remains portable across machines
            rel_path = os.path.relpath(full_path, target_dir)
            stat = os.stat(full_path)

            records[rel_path] = {
                "file_path": rel_path,
                "file_size": stat.st_size,
                "extension": os.path.splitext(filename)[1].lower() or "none",
                "modified_utc": datetime.fromtimestamp(
                    stat.st_mtime, tz=timezone.utc
                ).isoformat(),
                "sha256_hash": compute_sha256(full_path),
                "collected_utc": collected_utc,
            }
    return records


def collect_evidence(target_dir):
    """
    Perform a baseline collection of target_dir, store records in SQLite,
    and export a Chain-of-Custody CSV report.
    """
    # Reset any existing baseline database before starting a fresh collection
    if os.path.exists(DB_NAME):
        os.remove(DB_NAME)

    conn = init_db(DB_NAME)
    cursor = conn.cursor()
    records = scan_directory(target_dir)

    # Use parameterized queries to safely insert file metadata into SQLite
    for data in records.values():
        cursor.execute(
            """
            INSERT INTO evidence (
                file_path, file_size, extension, modified_utc, sha256_hash, collected_utc
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                data["file_path"],
                data["file_size"],
                data["extension"],
                data["modified_utc"],
                data["sha256_hash"],
                data["collected_utc"],
            ),
        )
    conn.commit()
    conn.close()

    # Export a human-readable Chain-of-Custody report for legal/audit review
    with open(CSV_NAME, "w", newline="") as csvfile:
        fieldnames = [
            "file_path",
            "file_size",
            "extension",
            "modified_utc",
            "sha256_hash",
            "collected_utc",
        ]
        writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
        writer.writeheader()
        for data in records.values():
            writer.writerow(data)

    print(f"[COLLECTED] {len(records)} files logged to {DB_NAME} and {CSV_NAME}.")


def verify_evidence(target_dir):
    """
    Re-scan target_dir and compare current SHA-256 hashes against the SQLite
    baseline to detect modified, deleted, or newly added files.
    """
    if not os.path.exists(DB_NAME):
        print(f"Error: {DB_NAME} not found. Run 'collect' first.")
        return

    # Load baseline file paths and SHA-256 hashes from SQLite
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT file_path, sha256_hash FROM evidence")
    baseline = dict(cursor.fetchall())
    conn.close()

    current = scan_directory(target_dir)

    modified = []
    deleted = []
    added = []

    # Check every baseline file for deletion or hash mismatch (tampering)
    for path, old_hash in baseline.items():
        if path not in current:
            deleted.append(path)
        elif current[path]["sha256_hash"] != old_hash:
            modified.append((path, old_hash, current[path]["sha256_hash"]))

    # Identify any new, untracked files introduced after baseline collection
    for path in current:
        if path not in baseline:
            added.append(path)

    # Output verification summary
    if not (modified or deleted or added):
        print(f"[INTEGRITY VERIFIED] {len(baseline)} files checked. 0 issues found.")
    else:
        print("[ALERT] Integrity discrepancies detected:")
        for path, old_h, new_h in modified:
            print(f"  MODIFIED: {path}\n    Old SHA-256: {old_h}\n    New SHA-256: {new_h}")
        for path in deleted:
            print(f"  DELETED:  {path}")
        for path in added:
            print(f"  ADDED:    {path}")


def main():
    """Parse CLI arguments and route execution to collect or verify mode."""
    parser = argparse.ArgumentParser(
        description="Forensic File Collector & Chain-of-Custody Verifier"
    )
    parser.add_argument(
        "mode",
        choices=["collect", "verify"],
        help="Operation mode: 'collect' creates a baseline; 'verify' checks integrity",
    )
    parser.add_argument("target_dir", help="Path to the target evidence directory")
    args = parser.parse_args()

    if not os.path.isdir(args.target_dir):
        print(f"Error: '{args.target_dir}' is not a valid directory.")
        return

    if args.mode == "collect":
        collect_evidence(args.target_dir)
    elif args.mode == "verify":
        verify_evidence(args.target_dir)


if __name__ == "__main__":
    main()