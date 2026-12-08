import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest


CHECK = Path(__file__).with_name("check.py").resolve()
SOURCE = {
    "Auth.java": """class Auth {
    void verify(SecondFactorRequest payload, String externalProviderAuthToken) {
        log.info("starting {}", payload);
        log.error("failed {}", payload);
        LOGGER.info("federated login {}", externalProviderAuthToken);
        log.error("auth token " + externalProviderAuthToken);
        log.warn("Access token missing");
        log.warn("Request {}", requestId);
        log.info("password reset for " + requestId);
    }
}
""",
    "auth.ts": """logger.info({ accessToken: session.accessToken });
console.warn(`login ${refreshToken}`);
logger.info({ requestId: req.id });
""",
    "auth.py": """logger.error("login: %s", refresh_token)
print(f"login: {otp}")
logger.error("Missing access token")
""",
    "Auth.kt": 'fun verify(accessToken: String) { logger.info("login {}", accessToken) }\n',
    "Auth.cs": 'class Auth { void Verify(string accessToken) { _logger.LogInformation("login {Token}", accessToken); } }\n',
    "auth.go": 'package demo\nfunc verify(accessToken string) { log.Printf("login %s", accessToken) }\n',
    "auth.mts": "console.error(refreshToken);\n",
    "auth.cts": "console.error(refreshToken);\n",
}


class CheckTest(unittest.TestCase):
    def test_only_new_unsafe_logs_block_and_diagnostics_omit_values(self):
        with TemporaryDirectory() as directory:
            repo = Path(directory)

            def git(*args):
                return subprocess.check_output(["git", "-C", repo, *args], text=True).strip()

            def commit(message):
                git("add", ".")
                git("-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                    "commit", "--quiet", "-m", message)
                return git("rev-parse", "HEAD")

            def run(base, head):
                return subprocess.run([sys.executable, CHECK, "--repo", repo, "--base", base,
                                       "--head", head], capture_output=True, text=True)

            git("init", "--quiet")
            (repo / "Existing.java").write_text(
                'class Existing { void check() { auditLog.info("{}", refreshToken); } }\n'
            )
            base = commit("Existing baseline")
            (repo / "Existing.java").rename(repo / "Moved.java")
            (repo / "Ordinary.java").write_text(
                'class Ordinary { void check() { log.info("login failed: {}", requestId); } }\n'
            )
            safe = commit("Rename existing source and add a safe log")
            result = run(base, safe)
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
            (repo / ".semgrepignore").write_text("*.java\n")
            for path, source in SOURCE.items():
                (repo / path).write_text(source)
            (repo / "Suppression.java").write_text(
                'class Suppression { void verify() { log.info("{}", authToken); /* nosemgrep */ } }\n'
            )
            (repo / "Moved.java").write_text(
                'class Existing { void check() {\n'
                'auditLog.info("{}", refreshToken);\n'
                'auditLog.info("{}", refreshToken);\n'
                '} }\n'
            )
            unsafe = commit("Synthetic regressions")
            result = run(safe, unsafe)
            self.assertEqual(result.returncode, 1, result.stderr + result.stdout)
            diagnostic_lines = {line.split("::", 2)[1] for line in result.stdout.splitlines()
                                if line.startswith("::error ")}
            expected = {"Auth.java": (3, 4, 5, 6), "auth.ts": (1, 2), "auth.py": (1, 2),
                        "Auth.kt": (1,), "Auth.cs": (1,), "auth.go": (2,), "Suppression.java": (1,),
                        "Moved.java": (3,), "auth.mts": (1,), "auth.cts": (1,)}
            self.assertEqual(diagnostic_lines,
                             {f"error file={path},line={line}"
                              for path, lines in expected.items() for line in lines})
            self.assertNotIn("externalProviderAuthToken", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
