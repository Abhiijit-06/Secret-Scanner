import os
import re
import subprocess
import sys
import json
import hashlib
import hmac
import secrets
import math
from collections import Counter
from datetime import datetime
SKIP = {".git", "node_modules", "venv", ".venv", "__pycache__"}
PATTERNS = {
    "Live key": r"live_[0-9a-z]{12}",
    "Test key": r"test_[0-9]{8}",
    "AWS key ID": r"AKIA[0-9A-Z]{16}",
    "GitHub token": r"ghp_[A-Za-z0-9]{36}",
    "OpenAI-style key": r"(?<![A-Za-z0-9_-])sk-(?:proj-)?[A-Za-z0-9_-]{20,}",
    "Private key": r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----",
}
NAME_PATTERN = re.compile(
    r"""(\w*(?:password|passwd|pwd|secret|token|api_?key)\w*)["']?\s*[:=]\s*["']([^"']{6,})["']""",
    re.IGNORECASE,
)
ANY_ASSIGNMENT = re.compile(r"""(\w+)["']?\s*[:=]\s*["']([^"'\s]{16,})["']""")
ENV_PATTERN = re.compile(
    r"""^\s*(?:export\s+)?([A-Z0-9_]*(?:PASSWORD|PASSWD|PWD|SECRET|TOKEN|API_?KEY)[A-Z0-9_]*)=([^\s"'#$]{6,})\s*(?:#.*)?$"""
)
PLACEHOLDERS = ("your_", "example", "changeme", "xxxx", "<", "${")
STAGES = {
    1: ("CRITICAL", "Pushed: in a commit on a remote"),
    2: ("HIGH", "Committed: in Git history, not seen on a remote"),
    3: ("MEDIUM", "At risk: in a file or staged change Git could commit"),
    4: ("LOW", "Local: ignored by Git or outside a repository"),
}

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

def is_placeholder(value):
    return any(word in value.lower() for word in PLACEHOLDERS)

def is_known(value):
    return any(re.search(p, value) for p in PATTERNS.values())

def entropy(text):
    total = len(text)
    return -sum((n / total) * math.log2(n / total) for n in Counter(text).values())

def check_line(line, where, when):
    for label, pattern in PATTERNS.items():
        for match in re.finditer(pattern, line):
            record(match.group(), label, where, when)

    for match in NAME_PATTERN.finditer(line):
        name_found, value = match.groups()
        if is_placeholder(value) or is_harmless(name_found, value) or is_known(value):
            continue
        record(value, f"secret in '{name_found}'", where, when)

    for match in ANY_ASSIGNMENT.finditer(line):
        name_found, value = match.groups()
        if re.search(r"password|passwd|pwd|secret|token|api_?key|commit|sha|hash", name_found, re.IGNORECASE):
            continue
        if "://" in value or is_placeholder(value) or is_known(value):
            continue
        if entropy(value) >= 3.5:
            record(value, f"random-looking value in '{name_found}'", where, when)
    match = ENV_PATTERN.search(line)
    if match:
        name_found, value = match.groups()
        if not (is_placeholder(value) or is_known(value) or is_harmless(name_found, value)):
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

def author(path, line):
    if not path.lower().endswith(".jsonl"):
        return ""
    try:
        data = json.loads(line)
    except json.JSONDecodeError:
        return ""
    if not isinstance(data, dict):
        return ""
    message = data.get("message")
    if not isinstance(message, dict):
        message = data
    content = message.get("content")
    if isinstance(content, list) and any(
            isinstance(part, dict) and part.get("type") == "tool_result"
            for part in content):
        return " (from tool output)"
    labels = {"user": " (in a user message)",
              "assistant": " (in an AI reply)",
              "tool": " (from tool output)"}
    return labels.get(str(message.get("role")), "")

def line_texts(path, line):
    if path.lower().endswith(".jsonl"):
        try:
            return list(json_texts(json.loads(line)))
        except json.JSONDecodeError:
            pass
    return [line]

def decode_texts(path, content):
    lower = path.lower()
    if lower.endswith((".json", ".ipynb")):
        try:
            data = json.loads(content.lstrip("\ufeff"))
        except json.JSONDecodeError:
            pass  
        else:
            if lower.endswith(".ipynb") and isinstance(data, dict):
                for number, cell in enumerate(data.get("cells", []), start=1):
                    for text in json_texts(cell):
                        yield f"{path}, cell {number}", text
            else:
                for text in json_texts(data):
                    yield path, text
            return

    for number, line in enumerate(content.split("\n"), start=1):
        for text in line_texts(path, line):
            yield f"{path}, line {number}{author(path, line)}", text

def git(folder, *args):
    return subprocess.run(["git", "-C", folder, *args], capture_output=True,
                          encoding="utf-8", errors="ignore")

def should_skip(path):
    try:
        if os.path.getsize(path) > 1_000_000:
            return True
        with open(path, "rb") as file:
            return b"\0" in file.read(1024)
    except OSError:
        return True

def read_texts(path):
    with open(path, encoding="utf-8-sig", errors="ignore") as file:
        yield from decode_texts(path, file.read())

def scan_files(folder):
    for root, dirs, files in os.walk(folder):
        dirs[:] = [d for d in dirs if d not in SKIP]
        for name in files:
            path = os.path.join(root, name)
            if should_skip(path):
                continue
            when = os.path.getmtime(path)
            for where, text in read_texts(path):
                check_line(text, where, when)

def scan_history(repo, prefix=""):
    result = git(repo, "log", "-p", "--all", "--no-ext-diff",
                 "--no-textconv", "--format=commit:%h %ct")
    if result.returncode != 0:
        print("WARNING: Git history was not scanned:", result.stderr.strip())
        return
    commit = file_name = where = ""
    when = 0
    whole_file = False
    for line in result.stdout.splitlines():
        if line.startswith("commit:"):
            commit, stamp = line[7:].split()
            when = int(stamp)
        elif line.startswith("+++ "):
            file_name = line[6:].rstrip("\t")
            where = f"history {commit}, {prefix}{file_name}"
            whole_file = file_name.lower().endswith((".json", ".ipynb"))
            if whole_file:
                content = git(repo, "show", f"{commit}:{file_name}").stdout
                for _, text in decode_texts(file_name, content):
                    check_line(text, where, when)
        elif line.startswith("+") and not whole_file:
            for text in line_texts(file_name, line[1:]):
                check_line(text, where + author(file_name, line[1:]), when)

def find_repos(folder):
    repos = []
    if git(folder, "rev-parse", "--git-dir").returncode == 0:
        repos.append(folder)
    for root, dirs, files in os.walk(folder):
        if root != folder and (".git" in dirs or ".git" in files):
            repos.append(root)
        dirs[:] = [d for d in dirs if d not in SKIP]
    return repos

def scan_all_history(folder):
    repos = find_repos(folder)
    if not repos:
        print("WARNING: no Git repository found, so history was not scanned.")
    for repo in repos:
        relative = os.path.relpath(repo, folder)
        scan_history(repo, "" if relative == "." else relative + "/")

def scan_staged(folder):
    result = git(folder, "diff", "--cached", "-U0", "--no-ext-diff", "--no-textconv")
    if result.returncode != 0:
        print("ERROR: could not read staged changes:", result.stderr.strip())
        sys.exit(2)
    file_name = ""
    for line in result.stdout.splitlines():
        if line.startswith("+++ "):
            file_name = line[6:]
        elif line.startswith("+"):
            check_line(line[1:], f"staged, {file_name}", datetime.now().timestamp())
def stage_of(where, pushed):
    if where.startswith("history "):
        commit = where.split()[1].rstrip(",")
        return 1 if commit in pushed else 2
    if where.startswith("staged, "):
        return 3
    path = os.path.abspath(re.split(r", (?:line|cell) \d+(?: \(.*\))?$", where)[0])
    code = git(os.path.dirname(path), "check-ignore", "-q", path).returncode
    return 3 if code == 1 else 4
STATE = os.path.join(os.path.expanduser("~"), ".secret-scanner")

def load_key():
    os.makedirs(STATE, exist_ok=True)
    path = os.path.join(STATE, "key")
    try:
        with open(path, "xb") as file:  
            file.write(secrets.token_bytes(32))
    except FileExistsError:
        pass
    with open(path, "rb") as file:
        return file.read()

def baseline_path(folder):
    full = os.path.normcase(os.path.abspath(folder))
    return os.path.join(STATE, hashlib.sha256(full.encode()).hexdigest()[:16] + ".json")

def save_baseline(folder):
    with open(baseline_path(folder), "w") as file:
        json.dump({key: trail["label"] for key, trail in trails.items()}, file)
    print("\nScan saved for later verification.")

def compare(old, new):
    return set(old) - set(new), set(old) & set(new), set(new) - set(old)

def verify(folder):
    try:
        with open(baseline_path(folder)) as file:
            old = json.load(file)
    except FileNotFoundError:
        print("\nNo saved scan for this folder. Run with --save first.")
        return
    gone, still, new = compare(old, trails)

    print("\n===== Fix Verification =====")
    for key in gone:
        print(f"GONE:  {old[key]}")
    for key in still:
        places = [where for _, where in trails[key]["places"]]
        only_history = all(where.startswith("history ") for where in places)
        note = " (removed from files, still in Git history)" if only_history else ""
        print(f"STILL: {trails[key]['label']}{note}")
    for key in new:
        print(f"NEW:   {trails[key]['label']}")
    print("Gone means not found by this scan. It does not mean the key is revoked.")

def print_report(folder):
    pushed = set()
    for repo in find_repos(folder):
        pushed |= set(git(repo, "log", "--remotes", "--format=%h").stdout.split())

    report = []
    for trail in trails.values():
        places = sorted(trail["places"])
        rank = min(stage_of(where, pushed) for _, where in places)
        report.append((rank, trail["label"], places))

    for number, (rank, label, places) in enumerate(sorted(report), start=1):
        risk, note = STAGES[rank]
        print(f"\n[{risk}] Secret {number}: {label}")
        print(f"  Why: {note}")
        for when, where in places:
            time_text = datetime.fromtimestamp(when).strftime("%d %b %H:%M")
            print(f"  {time_text}  {where}")
        print("  Fix: if it is real, revoke it, create a new one, then remove the copies.")

    print("\n===== Summary =====")
    for rank, (risk, _) in STAGES.items():
        print(f"{risk}: {sum(1 for item in report if item[0] == rank)}")
    print(f"Total: {len(trails)} different secrets, {found} sightings")
if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    folder = args[0] if args else "."

    if "--staged" in sys.argv:
        scan_staged(folder)
        if found:
            print_report(folder)
            print("\nCommit blocked: remove the secrets above and try again.")
            sys.exit(1)
        print("No secrets found in staged changes.")
    else:
        if "--save" in sys.argv or "--verify" in sys.argv:
            KEY = load_key()  
        scan_files(folder)
        scan_all_history(folder)
        print_report(folder)
        if "--verify" in sys.argv:
            verify(folder)
        if "--save" in sys.argv:
            save_baseline(folder)
