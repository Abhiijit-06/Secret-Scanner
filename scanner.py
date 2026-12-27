import os
import re
import subprocess
import sys
import json
import hashlib
import hmac
import secrets
from datetime import datetime
import math
from collections import Counter

SKIP = {".git", "node_modules", "venv", ".venv", "__pycache__"}
PATTERNS = {
    "Live key": r"live_[0-9a-z]{12}",
    "AWS key ID": r"AKIA[0-9A-Z]{16}",
    "GitHub token": r"ghp_[A-Za-z0-9]{36}",
}
NAME_PATTERN = re.compile(
    r"""(\w*(?:password|passwd|pwd|secret|token|api_?key)\w*)["']?\s*[:=]\s*["']([^"']{6,})["']""",
    re.IGNORECASE,
)
PLACEHOLDERS = ("your_", "example", "changeme", "xxxx", "<")

found = 0
KEY = secrets.token_bytes(32)
trails = {}

def record(value, label, where, when):
    global found
    fingerprint = hmac.new(KEY, value.encode(), hashlib.sha256).hexdigest()
    trail = trails.setdefault(fingerprint, {"label": label, "places": []})
    trail["places"].append((when, where))
    found += 1

def is_harmless(name, value):
    looks_like_text = " " in value
    looks_like_address = (value.startswith("http")
                          and "@" not in value and "?" not in value)
    harmless_name = name.lower().endswith(("_label", "_question", "_url"))
    return harmless_name and (looks_like_text or looks_like_address)

ANY_ASSIGNMENT = re.compile(r"""(\w+)["']?\s*[:=]\s*["']([^"'\s]{16,})["']""")
ENV_PATTERN = re.compile(
    r"""^\s*(?:export\s+)?([A-Z0-9_]*(?:PASSWORD|PASSWD|PWD|SECRET|TOKEN|API_?KEY)[A-Z0-9_]*)=([^\s"'#$]{6,})\s*(?:#.*)?$"""
)

def entropy(text):
    total = len(text)
    return -sum((n / total) * math.log2(n / total) for n in Counter(text).values())

def check_line(line, where, when):
    for label, pattern in PATTERNS.items():
        for match in re.finditer(pattern, line):
            record(match.group(), label, where, when)
    for match in NAME_PATTERN.finditer(line):
        name_found, value = match.groups()
        if any(word in value.lower() for word in PLACEHOLDERS):
            continue
        if is_harmless(name_found, value):
            continue
        if any(re.search(p, value) for p in PATTERNS.values()):
            continue
        record(value, f"secret in '{name_found}'", where, when)
    for match in ANY_ASSIGNMENT.finditer(line):
        name_found, value = match.groups()
        if re.search(r"password|passwd|pwd|secret|token|api_?key|commit|sha|hash", name_found, re.IGNORECASE):
            continue  # handled by the name check, or probably an ID
        if "://" in value or any(word in value.lower() for word in PLACEHOLDERS):
            continue
        if any(re.search(p, value) for p in PATTERNS.values()):
            continue
        if entropy(value) >= 3.5:
            record(value, f"random-looking value in '{name_found}'", where, when)
            # Check 4: unquoted values in .env-style lines
    match = ENV_PATTERN.search(line)
    if match:
        name_found, value = match.groups()
        placeholder = any(word in value.lower() for word in PLACEHOLDERS)
        known = any(re.search(p, value) for p in PATTERNS.values())
        if not placeholder and not known and not is_harmless(name_found, value):
            record(value, f"secret in '{name_found}'", where, when)

def json_texts(data, name=""):
    if isinstance(data, dict):
        for key, value in data.items():
            yield from json_texts(value, key)
    elif isinstance(data, list):
        for item in data:
            yield from json_texts(item, name)
    elif isinstance(data, str):
        if re.search(r"password|passwd|pwd|secret|token|api_?key", name, re.IGNORECASE):
            yield f'{name} = "{data}"'
        else:
            yield from data.splitlines()

def scan_files(folder):
    for root, dirs, files in os.walk(folder):
        dirs[:] = [d for d in dirs if d not in SKIP]
        for name in files:
            path = os.path.join(root, name)
            when = os.path.getmtime(path)
            with open(path, encoding="utf-8", errors="ignore") as file:
                for number, line in enumerate(file, start=1):
                    texts = [line]
                    if name.endswith(".jsonl"):
                        try:
                            texts = list(json_texts(json.loads(line)))
                        except json.JSONDecodeError:
                            pass
                    for text in texts:
                        check_line(text, f"{path}, line {number}", when)

def scan_history(folder):
    result = subprocess.run(
        ["git", "-C", folder, "log", "-p", "--all", "--no-ext-diff",
         "--no-textconv", "--format=commit:%h %ct"],
        capture_output=True, encoding="utf-8", errors="ignore",
    )
    if result.returncode != 0:
        print("WARNING: Git history was not scanned:", result.stderr.strip())
        return
    commit = file_name = ""
    when = 0
    for line in result.stdout.splitlines():
        if line.startswith("commit:"):
            commit, stamp = line[7:].split()
            when = int(stamp)
        elif line.startswith("+++ "):
            file_name = line[6:]
        elif line.startswith("+"):
            check_line(line[1:], f"history {commit}, {file_name}", when)
def scan_staged(folder):
    result = subprocess.run(
        ["git", "-C", folder, "diff", "--cached", "-U0",
         "--no-ext-diff", "--no-textconv"],
        capture_output=True, encoding="utf-8", errors="ignore",
    )
    if result.returncode != 0:
        print("ERROR: could not read staged changes:", result.stderr.strip())
        sys.exit(2)
    file_name = ""
    for line in result.stdout.splitlines():
        if line.startswith("+++ "):
            file_name = line[6:]
        elif line.startswith("+"):
            check_line(line[1:], f"staged, {file_name}", datetime.now().timestamp())

def print_report():
    report = []
    for trail in trails.values():
        places = sorted(trail["places"])
        in_history = any(where.startswith("history ") for _, where in places)
        in_files = any(not where.startswith("history ") for _, where in places)

        if in_history and in_files:
            rank, risk, note = 1, "HIGH", "In Git history and still in your files"
        elif in_history:
            rank, risk, note = 2, "HIGH", "No longer in scanned files, but still in Git history"
        else:
            rank, risk, note = 3, "MEDIUM", "Found in local files, not in Git history"
        report.append((rank, risk, note, trail["label"], places))

    for number, (rank, risk, note, label, places) in enumerate(sorted(report), start=1):
        print(f"\n[{risk}] Secret {number}: {label}")
        print(f"  Why: {note}")
        for when, where in places:
            time_text = datetime.fromtimestamp(when).strftime("%d %b %H:%M")
            print(f"  {time_text}  {where}")
        print("  Fix: revoke it, create a new one, then remove the copies.")
        if any(where.startswith("history ") for _, where in places):
            print("  Note: deleting the line does not remove it from Git history.")

    high = sum(1 for item in report if item[1] == "HIGH")
    medium = sum(1 for item in report if item[1] == "MEDIUM")

    print("\n===== Summary =====")
    print(f"HIGH:   {high}")
    print(f"MEDIUM: {medium}")
    print(f"Total:  {len(trails)} different secrets, {found} sightings")

if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if a != "--staged"]
    folder = args[0] if args else "."

    if "--staged" in sys.argv:
        scan_staged(folder)
        if found:
            print_report()
            print("\nCommit blocked: remove the secrets above and try again.")
            sys.exit(1)  # non-zero tells Git to stop
        print("No secrets found in staged changes.")
    else:
        scan_files(folder)
        scan_history(folder)
        print_report()
