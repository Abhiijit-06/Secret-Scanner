import os
import subprocess
import sys
import tempfile
import unittest

import scanner

def count_findings(line):
    scanner.trails.clear()
    scanner.found = 0
    scanner.check_line(line, "test", 0)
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
        return result.returncode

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

class TestStaged(unittest.TestCase):
    def test_secret_blocks_commit(self):
        self.assertEqual(run_staged("API_KEY=fakeA8f3k2M9q1\n"), 1)

    def test_clean_file_is_allowed(self):
        self.assertEqual(run_staged("APP_NAME=demo\n"), 0)

if __name__ == "__main__":
    unittest.main()
