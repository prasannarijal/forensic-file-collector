# Forensic File Collector & Integrity Verifier

A Python CLI tool for defensible digital evidence collection, hash manifest generation, and integrity verification.

## Features
- **Recursive Collection:** Scans target directories and extracts filesystem metadata (relative path, size, extension, and UTC-normalized modification timestamps).
- **SHA-256 Hashing:** Computes cryptographic hashes in 64KB chunks to handle large files efficiently, and prints/logs the SHA-256 hash of the exported CSV manifest.
- **SQLite & CSV Logging:** Stores baseline evidence and an audit log of all runs (`runs` table with operator, case ID, target path, and UTC timestamp) in SQLite (`evidence.db`), and exports a UTF-8 CSV manifest (`evidence_manifest.csv`).
- **Baseline Protection:** Refuses to overwrite an existing `evidence.db` unless `--force` is passed, which archives the prior database (`evidence.db.bak-<timestamp>`) after scanning to preserve the audit trail.
- **Resilient Error Handling:** Logs unreadable files and permission-denied directories as `UNREADABLE` rather than crashing or silently dropping them, and logs skipped files (e.g., `.DS_Store`, symlinks, and tool outputs).
- **Integrity Verification:** Re-scans directories to flag modified, deleted, added, renamed/moved, unreadable, or newly readable files, exiting with code `1` when discrepancies are found.

## Usage
```bash
# Collect baseline evidence (--operator and --case are required)
python3 collector.py collect ./target_directory --operator "Prasanna" --case "CASE-001"

# Archive an existing baseline and collect a fresh one
python3 collector.py collect ./target_directory --operator "Prasanna" --case "CASE-002" --force

# Verify integrity against the SQLite baseline
python3 collector.py verify ./target_directory --operator "Prasanna"
```

## Test 1: Tamper Detection Demo

Create a temporary test folder, collect a baseline, simulate tampering (modify, rename, delete, add, and lock a file), and verify:

```bash
# 1. Create sample files
mkdir -p test_evidence/private
echo "Original contract" > test_evidence/contract.txt
echo "Q1,50000" > test_evidence/budget.csv
echo "Internal notes" > test_evidence/private/notes.txt
echo "Locked file" > test_evidence/secret.txt

# 2. Collect baseline
python3 collector.py collect ./test_evidence --operator "Prasanna" --case "CASE-001"

# 3. Simulate tampering
echo "Unauthorized edit" >> test_evidence/contract.txt
mv test_evidence/budget.csv test_evidence/budget_renamed.csv
rm test_evidence/private/notes.txt
echo "Untracked file" > test_evidence/private/leaked.txt
chmod 000 test_evidence/secret.txt

# 4. Run integrity verification and check exit code
python3 collector.py verify ./test_evidence --operator "Prasanna"
echo "Exit code: $?"

# 5. Restore file permissions
chmod 644 test_evidence/secret.txt
```

### Example Output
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

## Test 2: Edge Cases, Overwrite Protection & Audit Trail

Verify required flags, `--force` database archiving, symlink skipping, unreadable directories, `NOW READABLE` handling, and SQLite audit logging:

```bash
# 1. Reset test_evidence with a symlink, locked file, and locked directory
chmod -R 755 test_evidence 2>/dev/null
rm -rf test_evidence
mkdir -p test_evidence/locked_dir
echo "Original contract" > test_evidence/contract.txt
echo "Locked file" > test_evidence/secret.txt
echo "Hidden file" > test_evidence/locked_dir/hidden.txt
ln -s /etc/hosts test_evidence/external_link
chmod 000 test_evidence/secret.txt
chmod 000 test_evidence/locked_dir

# 2. Verify required flags are enforced (fails cleanly)
python3 collector.py collect ./test_evidence

# 3. Verify overwrite protection (refuses to overwrite existing evidence.db)
python3 collector.py collect ./test_evidence --operator "Prasanna" --case "CASE-002"

# 4. Collect with --force (archives old DB, logs locked items, skips symlink, hashes manifest)
python3 collector.py collect ./test_evidence --operator "Prasanna" --case "CASE-002" --force

# 5. Unlock secret.txt and verify NOW READABLE detection
chmod 644 test_evidence/secret.txt
python3 collector.py verify ./test_evidence --operator "Prasanna"
echo "Exit code: $?"

# 6. Restore directory permissions and inspect the SQLite audit log
chmod 755 test_evidence/locked_dir
sqlite3 evidence.db "SELECT id, mode, operator, case_id, summary FROM runs;"
```

### Example Output
```text
[COLLECTED] 3 items (2 unreadable, 1 skipped).
  Operator:        Prasanna | Case: CASE-002
  Outputs:         evidence.db, evidence_manifest.csv
  Manifest SHA256: 7af050e54d6f954fc8883b43bd828b9907d04677f1acad6441226ac68c77463f
  Prior DB saved:  evidence.db.bak-20261214T095337Z
  SKIPPED:         external_link (Symlink (not followed))
```

```text
[ALERT] Discrepancies found: 0 modified, 1 now_readable, 0 deleted, 0 added, 0 renamed, 1 unreadable:
  NOW READABLE: secret.txt (was unreadable in baseline)
    SHA-256: fd1c28f80c592c26991b4cd5e36782dee339026ecefa751a79b70b4140b61732
  UNREADABLE:   locked_dir (UNREADABLE DIR: Permission denied)
  SKIPPED:      external_link (Symlink (not followed))
Exit code: 1
```

```text
1|collect|Prasanna|CASE-002|Collected 3 items (2 unreadable, 1 skipped) | Manifest SHA-256: 7af050e54d6f954fc8883b43bd828b9907d04677f1acad6441226ac68c77463f
2|verify|Prasanna|CASE-002|Discrepancies found: 0 modified, 1 now_readable, 0 deleted, 0 added, 0 renamed, 1 unreadable
```

## Forensic Notes & Limitations
- **Read-Only Best Practice:** Reading files to compute hashes can update filesystem access timestamps (`atime`). Always run this tool against a forensic copy or a read-only mount.
- **Timestamps:** Captures modification time (`mtime`) normalized to UTC, as file creation timestamps (`birthtime`/`ctime`) behave inconsistently across operating systems.
- **Audit Log vs. Tamper-Proof Storage:** The SQLite `runs` table and CSV manifest hash provide an audit log, not tamper-proof storage (local SQLite files can be edited if not stored on write-once/append-only media).
- **Hash-Only Verification:** `verify` compares SHA-256 content hashes; metadata-only changes (such as an altered timestamp on identical file content) are not flagged.
- **Symlinks:** Symbolic links are skipped and logged rather than followed, preventing the tool from hashing files outside the target directory.
- **Rename Detection:** Renames are matched by SHA-256 hash, so duplicate or empty files may pair ambiguously.