# Forensic File Collector & Integrity Verifier

A Python CLI tool for defensible digital evidence collection and chain-of-custody verification.

## Features
- **Recursive Collection:** Scans target directories and extracts filesystem metadata (relative path, size, extension, and UTC-normalized modification timestamps).
- **SHA-256 Hashing:** Computes cryptographic hashes in 64KB chunks to handle large files efficiently.
- **SQLite & CSV Logging:** Stores baseline evidence in a queryable SQLite database (`evidence.db`) and exports a Chain-of-Custody report (`chain_of_custody.csv`).
- **Integrity Verification:** Re-scans directories to flag modified, deleted, or newly added files.

## Usage
```bash
# Collect baseline evidence
python3 collector.py collect ./target_directory

# Verify integrity against baseline
python3 collector.py verify ./target_directory
```

## Quick Test (Tamper Detection Demo)

Create a temporary test folder, collect a baseline, simulate tampering, and verify:

```bash
# 1. Create sample files
mkdir -p test_evidence/private
echo "Original contract" > test_evidence/contract.txt
echo "Q1,50000" > test_evidence/budget.csv
echo "Internal notes" > test_evidence/private/notes.txt

# 2. Collect baseline
python3 collector.py collect ./test_evidence

# 3. Simulate tampering (modify, delete, and add a file)
echo "Unauthorized edit" >> test_evidence/contract.txt
rm test_evidence/budget.csv
echo "Untracked file" > test_evidence/private/leaked.txt

# 4. Run integrity verification
python3 collector.py verify ./test_evidence
```

### Example Output
```text
[ALERT] Integrity discrepancies detected:
  MODIFIED: contract.txt
    Old SHA-256: 14784928e892fa9aee0bbab3aea572f193df6fd218d586c72a8d2d212a2e7e8c
    New SHA-256: 2c1a3712048d2dca766c150c0792df356873cb8588525a7f0760c790d536025f
  DELETED:  budget.csv
  ADDED:    private/leaked.txt
```
