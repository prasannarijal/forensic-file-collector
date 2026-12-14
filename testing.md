# Testing

Reproducible demos for `collector.py`. Both require a Unix-like system (macOS or Linux) and a non-root user, since the `chmod 000` steps do not trigger permission errors on Windows or as root. Test 2 also needs the `sqlite3` command-line tool.

## Test 1: Tamper Detection

Collect a baseline, simulate tampering (modify, rename, delete, add, and lock a file), and verify.

```bash
# 0. Start clean (safe to rerun)
chmod -R 755 test_evidence 2>/dev/null
rm -rf test_evidence evidence.db evidence_manifest.csv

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

# 4. Verify and check the exit code
python3 collector.py verify ./test_evidence --operator "Prasanna"
echo "Exit code: $?"

# 5. Restore file permissions
chmod 644 test_evidence/secret.txt
```

### Expected output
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

## Test 2: Edge Cases, Overwrite Protection, and Audit Trail

Run this immediately after Test 1, since step 3 relies on the `evidence.db` that Test 1 created. It covers required flags, `--force` archiving, symlink skipping, unreadable directories, `NOW READABLE` handling, and the SQLite audit log.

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

# 2. Required flags are enforced
python3 collector.py collect ./test_evidence

# 3. Overwrite protection (refuses to replace the existing evidence.db)
python3 collector.py collect ./test_evidence --operator "Prasanna" --case "CASE-002"

# 4. Collect with --force (archives old DB, logs locked items, skips symlink, hashes manifest)
python3 collector.py collect ./test_evidence --operator "Prasanna" --case "CASE-002" --force

# 5. Unlock secret.txt and verify NOW READABLE detection
chmod 644 test_evidence/secret.txt
python3 collector.py verify ./test_evidence --operator "Prasanna"
echo "Exit code: $?"

# 6. Restore directory permissions and inspect the audit log
chmod 755 test_evidence/locked_dir
sqlite3 evidence.db "SELECT id, mode, operator, case_id, summary FROM runs;"
```

### Expected output

Step 2 (missing flag, rejected by the argument parser):
```text
collector.py: error: the following arguments are required: --operator
```

Step 3 (existing baseline is protected):
```text
Error: 'evidence.db' already exists. Refusing to overwrite existing baseline. Pass --force to archive it and create a new baseline.
```

Step 4:
```text
[COLLECTED] 3 items (2 unreadable, 1 skipped).
  Operator:        Prasanna | Case: CASE-002
  Outputs:         evidence.db, evidence_manifest.csv
  Manifest SHA256: 7af050e54d6f954fc8883b43bd828b9907d04677f1acad6441226ac68c77463f
  Prior DB saved:  evidence.db.bak-20261214T095337Z
  SKIPPED:         external_link (Symlink (not followed))
```

Step 5:
```text
[ALERT] Discrepancies found: 0 modified, 1 now_readable, 0 deleted, 0 added, 0 renamed, 1 unreadable:
  NOW READABLE: secret.txt (was unreadable in baseline)
    SHA-256: fd1c28f80c592c26991b4cd5e36782dee339026ecefa751a79b70b4140b61732
  UNREADABLE:   locked_dir (UNREADABLE DIR: Permission denied)
  SKIPPED:      external_link (Symlink (not followed))
Exit code: 1
```

Step 6:
```text
1|collect|Prasanna|CASE-002|Collected 3 items (2 unreadable, 1 skipped) | Manifest SHA-256: 7af050e54d6f954fc8883b43bd828b9907d04677f1acad6441226ac68c77463f
2|verify|Prasanna|CASE-002|Discrepancies found: 0 modified, 1 now_readable, 0 deleted, 0 added, 0 renamed, 1 unreadable
```
