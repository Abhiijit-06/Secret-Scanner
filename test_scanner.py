import json
import os
import subprocess
import sys
import tempfile
import unittest
import scanner
def reset():
    scanner.trails.clear()
    scanner.found = 0

def count_findings(line):
    reset()
    scanner.check_line(line, "test", 0)
    return scanner.found

def count_in_file(name, data):
    reset()
    with tempfile.TemporaryDirectory() as folder:
        with open(os.path.join(folder, name), "w") as file:
            json.dump(data, file)
        scanner.scan_files(folder)
    return scanner.found

def run_staged(content):
    scanner_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scanner.py")
    with tempfile.TemporaryDirectory() as repo:
        subprocess.run(["git", "init", "-q", repo], check=True)
        with open(os.path.join(repo, ".env"), "w") as file:
            file.write(content)
        subprocess.run(["git", "-C", repo, "add", "-f", ".env"], check=True)
        result = subprocess.run(
            [sys.executable, scanner_path, repo, "--staged"], capture_output=True
        )
        return result.returncode, b"Commit blocked" in result.stdout

class TestDetection(unittest.TestCase):
    def test_lookalikes_are_ignored(self):
        lines = [
            'token_url = "https://api.mysite.test/login"',
            'password_label = "Enter your password"',
            'secret_question = "Favourite food?"',
            'api_key = "<paste-here>"',
            'commit_id = "3f8a9c2e7b1d4a6f0e5c8b2d9a7f1e4c6b0d3a5f"',
        ]
        for line in lines:
            with self.subTest(line=line):
                self.assertEqual(count_findings(line), 0)

    def test_tricky_secrets_are_found(self):
        lines = [
            'db_password = "correct horse battery"',
            'webhook_token = "http://hooks.mysite.test/T123/a8F3k2M9q1Z7"',
            'banana = "Xk9#mP2vQ7zL4wRt"',
        ]
        for line in lines:
            with self.subTest(line=line):
                self.assertEqual(count_findings(line), 1)

    def test_unquoted_env_secret_is_found(self):
        self.assertEqual(count_findings("API_KEY=fakeA8f3k2M9q1"), 1)

    def test_new_key_formats(self):
        fake_openai = "sk-" + "a1B2c3D4e5" * 3
        fake_header = "-----BEGIN " + "PRIVATE KEY-----"
        for line in (f'zebra = "{fake_openai}"', fake_header):
            with self.subTest(line=line[:10]):
                self.assertEqual(count_findings(line), 1)

class TestStaged(unittest.TestCase):
    def test_secret_blocks_commit(self):
        self.assertEqual(run_staged("API_KEY=fakeA8f3k2M9q1\n"), (1, True))

    def test_clean_file_is_allowed(self):
        self.assertEqual(run_staged("APP_NAME=demo\n"), (0, False))

class TestAIFiles(unittest.TestCase):
    def test_notebook_cell(self):
        data = {"cells": [{"source": ['db_password = "Zt5$kL8n"\n']}]}
        self.assertEqual(count_in_file("demo.ipynb", data), 1)

    def test_agent_config(self):
        data = {"env": {"API_KEY": "fakeA8f3k2M9q1"}}
        self.assertEqual(count_in_file("mcp.json", data), 1)

    def test_config_reference_is_ignored(self):
        data = {"env": {"API_KEY": "${API_KEY}"}}
        self.assertEqual(count_in_file("mcp.json", data), 0)

class TestHistory(unittest.TestCase):
    def test_nested_repo_and_ai_files_in_history(self):
        reset()
        with tempfile.TemporaryDirectory() as folder:
            repo = os.path.join(folder, "inner")
            subprocess.run(["git", "init", "-q", repo], check=True)
            chat = os.path.join(repo, "chat.jsonl")
            config = os.path.join(repo, "mcp.json")
            with open(chat, "w") as file:
                json.dump({"content": 'db_password = "Zt5$kL8n"'}, file)
            with open(config, "w") as file:
                json.dump({"env": {"API_KEY": "fakeA8f3k2M9q1"}}, file)

            git = ["git", "-C", repo, "-c", "user.name=Test",
                   "-c", "user.email=test@example.com"]
            subprocess.run(git + ["add", "."], check=True)
            subprocess.run(git + ["commit", "-q", "-m", "add"], check=True)
            os.remove(chat)
            os.remove(config)

            scanner.scan_all_history(folder)
        self.assertEqual(len(scanner.trails), 2)

class TestAuthor(unittest.TestCase):
    def test_who_wrote_the_message(self):
        cases = [
            ({"role": "user"}, " (in a user message)"),
            ({"role": "assistant"}, " (in an AI reply)"),
            ({"role": "user", "content": [{"type": "tool_result"}]}, " (from tool output)"),
        ]
        for record, expected in cases:
            with self.subTest(expected=expected):
                self.assertEqual(scanner.author("chat.jsonl", json.dumps(record)), expected)
class TestVerify(unittest.TestCase):
    def test_gone_still_and_new(self):
        gone, still, new = scanner.compare({"a": 1, "b": 2}, {"b": 2, "c": 3})
        self.assertEqual((gone, still, new), ({"a"}, {"b"}, {"c"}))

if __name__ == "__main__":
    unittest.main()
