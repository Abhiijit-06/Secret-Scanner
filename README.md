# Secret Scanner

A Python tool that finds secrets left in files, Git history and AI chat records, then groups copies of the same secret into a **leak trail**.

> All secrets in `test-files` are fake and included only for testing.

## Features

- Scans a folder and its subfolders
- Finds deleted secrets in Git history
- Decodes JSONL chat records
- Groups identical secrets using a keyed fingerprint (HMAC-SHA256)
- Rates each secret HIGH or MEDIUM and suggests a fix
- Never prints secret values in its report

## Requirements

- Python 3
- Git, for history scanning

No third-party Python packages are needed. Developed and tested on Windows.

## Usage

```bash
python scanner.py path/to/folder
```
Run the tests:

```bash
python -m unittest -v
```

Use `python3` on Linux. Without a folder, the current folder is scanned.

## Detection Methods

| Method | What it looks for |
|---|---|
| Known patterns | AWS key IDs, GitHub `ghp_` tokens and a made-up `live_` test format |
| Variable names | `password`, `token`, `secret`, `api_key` and similar |
| Context rules | Skips common placeholders and harmless descriptions |
| Entropy | Random-looking values of 16 or more characters |
| `.env` lines | Unquoted values with uppercase secret names |

## Risk Levels

| Level | Meaning |
|---|---|
| CRITICAL | In a commit known to be on a remote |
| HIGH | In Git history, not seen on a remote |
| MEDIUM | In a file or staged change Git could commit |
| LOW | In an ignored file or outside a repository |

"Pushed" is based on what local Git knows about the remote, so it may be out of date.

## Example Output

```text
[HIGH] Secret 1: AWS key ID
  Why: In Git history and still in your files
  24 Dec 18:59  history 55c3e2c, config.py
  24 Dec 19:19  test-files\config.py, line 2
  Fix: revoke it, create a new one, then remove the copies.
  Note: deleting the line does not remove it from Git history.
```

This example comes from a local practice repository, whose history is not included here. Times suggest a likely order, but do not prove how a secret spread.

## Early Test Results

| Test | Result |
|---|---|
| Harmless lines wrongly flagged | 3 of 5 at first, 0 of 5 after changes |
| Hard-to-spot fake secrets found | 3 of 3 |
| Generated GitHub-style token | Found by this tool and Gitleaks |

These tests are very small and were used to tune the rules. They do not measure real-world accuracy.

## Generate a Test Token

```bash
python make_fake.py
git init compare-test
python scanner.py compare-test
```
## Pre-commit Hook

Blocks a commit when staged changes contain a detected secret.

Create `.git/hooks/pre-commit` in your project:

```sh
#!/bin/sh
python "/path/to/scanner.py" . --staged
```

On Linux, also run `chmod +x .git/hooks/pre-commit`.

## Tests

```bash
python -m unittest -v
```

## Limitations

- Recognises only a few major key formats
- Can miss secrets and raise false alarms
- Does not check repositories nested inside the scanned folder
- Does not decode JSONL content inside Git history
- Skips files over 1 MB and apparent binary files during file scanning, so secrets inside them are missed

## Planned Improvements

- Jupyter notebook and agent config support
- Larger benchmark against Gitleaks and TruffleHog

