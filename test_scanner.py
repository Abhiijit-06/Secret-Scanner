import unittest
import scanner

def count_findings(line):
    scanner.trails.clear()
    scanner.found = 0
    scanner.check_line(line, "test", 0)
    return scanner.found

class TestDetection(unittest.TestCase):
    def test_unquoted_env_secret_is_found(self):
        self.assertEqual(count_findings("API_KEY=fakeA8f3k2M9q1"), 1)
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

if __name__ == "__main__":
    unittest.main()