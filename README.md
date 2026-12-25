# Secret Scanner

A Python tool that finds secrets left in files, Git history and AI chat records, then groups copies of the same secret into a leak trail.

All secrets in test-files are fake and included only for testing.

Features:
Scans a folder and its subfolders.
Scans lines added in past Git commits, so deleted secrets are still found.
Decodes JSONL chat records before checking them.
Groups identical secrets using a keyed fingerprint (HMAC-SHA256).
Rates each secret HIGH or MEDIUM and suggests a fix.
Never prints the secret values in its report.


Requirements:
Python 3
Git, for history scanning

No third-party Python packages are needed. Developed and tested on Windows.

Usage:
bash:

git clone <your-repository-url>
cd <repository-folder>
python scanner.py path/to/folder

Use python3 on Linux. Always give the folder you want to scan; without it, the current folder is scanned.

How it detects secrets

Known patterns:	AWS access key IDs, GitHub ghp_ tokens and a made-up live_ format used for testing
Variable names:	Names containing words such as password, token, secret or api_key
Context rules:	Skips common placeholders, and descriptive names with plain text or web addresses
Entropy:	Random-looking values of 16 or more characters under other names


Risk levels:

HIGH:	The secret is in Git history
MEDIUM:	The secret was found in files, but not in the scanned history


Example output:
[HIGH] Secret 1: AWS key ID
  Why: In Git history and still in your files
  24 Dec 18:59  history 55c3e2c, config.py
  24 Dec 19:19  test-files\config.py, line 2
  Fix: revoke it, create a new one, then remove the copies.
  Note: deleting the line does not remove it from Git history.

This example comes from a local practice repository. Cloning this project does not recreate that history.

Times show when a file was last changed or a commit was made. They suggest a likely order, but do not prove how a secret spread.

Early test results:
              
Harmless lookalikes wrongly flagged: 	3 of 5 at first, 0 of 5 after changes
Hard-to-spot fake secrets found (final rules):	3 of 3
Generated GitHub-style token:	Found by this tool and by Gitleaks

These tests are very small and were used to tune the rules. They do not measure real-world accuracy.

Generate a test token
make_fake.py writes a random, fake GitHub-style token to compare-test/app.py.

bash:

python make_fake.py
git init compare-test
python scanner.py compare-test


Limitations
Recognises only a few key formats.
Can miss short or unusual secrets, and can raise false alarms.
Does not check the history of repositories nested inside the scanned folder.
Decodes JSONL files, but not JSONL content inside Git history.
Does not yet skip large or binary files.


Planned improvements
Git pre-commit hook to block leaks
Jupyter notebook and agent config support
Larger benchmark against Gitleaks and TruffleHog
