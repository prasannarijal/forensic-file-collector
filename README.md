# Forensic File Collector & Integrity Verifier

A Python CLI tool for file integrity baselining, hash manifest generation, and audit-logged verification.

## Features
- **Collection:** Recursively scans a directory and records relative path, size, extension, and UTC modification time.
- **Hashing:** SHA-256 in 64KB chunks, plus a hash of the exported CSV manifest.
- **Logging:** Baseline in SQLite (`evidence.db`), UTF-8 CSV manifest (`evidence_manifest.csv`), and a `runs` audit table (operator, case ID, target path, UTC timestamp).
- **Baseline protection:** Won't overwrite an existing baseline without `--force`, which archives the old database first.
- **Resilience:** Unreadable files and directories are logged as `UNREADABLE`, and skipped items (symlinks, `.DS_Store`, tool outputs) are listed instead of dropped silently.
- **Verification:** Flags modified, deleted, added, renamed, unreadable, and newly readable files, and exits with code `1` on any discrepancy.

## Usage
```bash
# Collect a baseline (--operator and --case are required)
python3 collector.py collect ./target_directory --operator "Prasanna" --case "CASE-001"

# Archive the existing baseline and collect a fresh one
python3 collector.py collect ./target_directory --operator "Prasanna" --case "CASE-002" --force

# Verify against the baseline
python3 collector.py verify ./target_directory --operator "Prasanna"
```

## Example: Tamper Detection
After collecting a baseline, one file was edited, one renamed, one deleted, one added, and one locked:

```text
[ALERT] Discrepancies found: 1 modified, 0 now_readable, 1 deleted, 1 added, 1 renamed, 1 unreadable:
  MODIFIED:     contract.txt
    Old SHA-256: 0eb2f24bfd1e660d670e51e648bfcb13c079a3d73ee96df6707dda1046f2c794
    New SHA-256: 0bf551bb7f7b477d7d2a17ee299a2dcfe5ad576d14260b70dddf14575106f81b
  RENAMED:      budget.csv -> budget_renamed.csv
    SHA-256: a4d0d5b523ed45dc3284ce6d1a135523d7b375e61645ca277144ae6318258451
  DELETED:      private/notes.txt
  ADDED:        private/leaked.txt
  UNREADABLE:   secret.txt (UNREADABLE: Permission denied)
Exit code: 1
```

Full reproducible walkthroughs, including edge cases and the audit log, are in [TESTING.md](TESTING.md).

## Limitations
- **Audit log, not tamper-proof storage.** The SQLite file can be edited unless kept on write-once media. The manifest hash is recorded at collection but not yet re-checked by `verify`.
- **Hash-only verification.** Metadata-only changes, such as an altered timestamp on identical content, are not flagged.
- **Modified time only.** Creation time is captured inconsistently across operating systems, so it is not recorded.
- **Hash-based rename detection.** Duplicate or empty files may pair ambiguously.
- **File symlinks are skipped, not followed,** so the tool never hashes content outside the target directory.
- **Run it on a forensic copy or read-only mount.** Reading files can update access timestamps.
- **Other known gaps:** `--force` overwrites the previous CSV manifest (the old DB is archived), a directory that becomes unreadable after collection shows its contents as `DELETED`, and exit code `1` is used for both discrepancies and hard errors.
