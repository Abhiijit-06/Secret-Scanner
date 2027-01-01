# Secret Scanner
![Tests](https://github.com/Abhiijit-06/Secret-Scanner/actions/workflows/tests.yml/badge.svg)

A Python tool that finds secrets left in files, Git history and AI chat records, groups copies of the same secret into a **leak trail**, and ranks how far each one has travelled.

> All secrets shown or stored for testing in this project are fake.

## Features

- Scans files, folders and Git history, including nested repositories
- Decodes JSONL chat records, Jupyter notebooks and JSON agent configs
- Shows whether a key appeared in a user message, AI reply or tool output (JSONL chats)
- Groups identical secrets using a keyed fingerprint (HMAC-SHA256)
- Ranks exposure from LOW to CRITICAL and suggests a fix
- Blocks commits with a pre-commit hook
- Never prints secret values in its report
- Runs tests automatically on Linux and Windows with GitHub Actions
- Verifies fixes by showing which secrets are gone, still present or new

## Requirements

- Python 3
- Git

## Usage

```bash
python scanner.py path/to/folder
```

Save a scan, fix your leaks, then check again:

```bash
python scanner.py path/to/folder --save
python scanner.py path/to/folder --verify
```

Use `python3` on Linux. Without a folder, the current folder is scanned.

Fingerprints and the key used to make them are stored in `~/.secret-scanner`, not in your project.

## Detection Methods

| Method | What it looks for |
|---|---|
| Known patterns | AWS key IDs, GitHub `ghp_` tokens, OpenAI-style `sk-` keys, private key headers, and made-up `live_` and `test_` formats |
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
[CRITICAL] Secret 1: secret in 'API_KEY'
  Why: Pushed: in a commit on a remote
  28 Dec 20:58  stage-demo\.env, line 1
  28 Dec 20:59  history 955b733, .env
  Fix: if it is real, revoke it, create a new one, then remove the copies.
```

This comes from a local practice repository with a fake key. Times suggest a likely order, but do not prove how a secret spread.

## Pre-commit Hook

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

12 tests cover detection, AI files, Git history, message sources and commit blocking.

## Early Test Results

| Test | Result |
|---|---|
| Harmless lines wrongly flagged | 3 of 5 at first, 0 of 5 after changes |
| Hard-to-spot fake secrets found | 3 of 3 |
| Generated GitHub-style token | Found by this tool and Gitleaks |

These tests are very small and were used to tune the rules.

## Limitations

- Recognises only a few key formats
- Can miss secrets and raise false alarms
- Private keys are matched by header, so different keys may be grouped together
- Message source labels depend on the chat format and do not prove who first leaked a key
- Staged changes are checked as raw lines, so some secrets in chat files, notebooks and JSON configs may be missed
- File scanning skips files over 1 MB and apparent binary files
- The pre-commit hook can be skipped with `git commit --no-verify`
- "Gone" means the scan no longer found a secret, not that it was revoked

