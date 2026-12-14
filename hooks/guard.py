#!/usr/bin/env python3
"""askfirst guard: a Claude Code PreToolUse hook that stops secrets from leaking.

It blocks three things:
  1. Writing a real-looking secret (API key, token, password, private key) into a file.
  2. Reading a .env file, which would send your secrets to the model.
  3. A git commit that includes a .env file or a secret in the staged changes.

Standard library only. Reads the hook payload as JSON on stdin and prints a
JSON decision on stdout. Exit code is always 0, so a crash never bricks the
session (it fails open and says so on stderr).

False positive? Put `askfirst:allow` on the same line and it is skipped.
"""
import fnmatch
import json
import os
import re
import subprocess
import sys
import time

ALLOW_MARK = "askfirst:allow"

# Well-known key formats. Order matters: the first match names the secret.
PROVIDER_PATTERNS = [
    ("Anthropic API key", r"\bsk-ant-[A-Za-z0-9_\-]{20,}"),
    ("OpenAI API key", r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{20,}"),
    ("Stripe key", r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}"),
    ("AWS access key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("GitHub token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})"),
    ("Slack token", r"\bxox[abposr]-[A-Za-z0-9\-]{10,}"),
    ("Google API key", r"\bAIza[0-9A-Za-z_\-]{35}"),
    ("private key", r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----"),
]
# user:password@host inside any URL (database URLs, broker URLs, ...).
URL_PASSWORD = re.compile(r"\b[a-z][a-z0-9+.\-]*://[^\s:/@'\"]+:([^\s@/'\"]{3,})@", re.I)
# api_key = "...", "password": "...", SECRET_TOKEN='...'
GENERIC = re.compile(
    r"""(?ix)
    \b[\w.\-]*(?:api[_\-]?key|secret|token|passw(?:or)?d|pwd|access[_\-]?key|auth[_\-]?key|private[_\-]?key)[\w\-]*
    ["']?\s*[:=]\s*["']([^"'\s]{8,})["']
    """
)
# Every pattern above needs one of these strings (lowercased). Plain substring checks are
# fast, so lines without any of them skip the slower regex checks.
QUICK = ("sk-", "sk_", "rk_", "akia", "asia", "ghp_", "gho_", "ghu_", "ghs_", "ghr_",
         "github_pat_", "xox", "aiza", "private key", "://", "key", "secret", "token", "passw", "pwd")
PLACEHOLDER_WORDS = (
    "your", "example", "placeholder", "changeme", "change_me", "dummy", "fake", "sample",
    "redacted", "xxxx", "****", "<", "${", "{{", "process.env", "os.environ", "getenv", "env(",
)
ENV_SAFE_SUFFIXES = (".example", ".sample", ".template", ".dist", ".defaults")
SECRET_FILE_NAMES = {"id_rsa", "id_ed25519", "id_ecdsa", "credentials.json", "service-account.json"}
VENDOR_DIRS = {"node_modules", "vendor", ".venv", "venv", "dist", "build", ".next", "target"}
READ_COMMANDS = (r"(?:cat|type|more|less|head|tail|bat|nl|strings|get-content|gc|od|xxd|"
                 r"grep|egrep|fgrep|rg|ag|awk|findstr|select-string|sls|cut|sort|diff)")


ENV_NAMES = (".env", ".env.local", ".env.production", ".env.development")
ENV_MENTION = re.compile(r"\.env\b(?!\.(?:example|sample|template))|\bid_(?:rsa|ed25519|ecdsa)\b|\.pem\b")
# Inline code (python -c, node -e...) can open any file, so a mention of .env there is a read.
RUNS_CODE = re.compile(r"(?i)\b(?:python3?|py|node|deno|bun|ruby|perl|php|pwsh|powershell)\b"
                       r"[^|;&\n]*\s-(?:c|e|r|p|command)\b")
COPIES = re.compile(r"(?i)\b(?:cp|copy|mv|move|scp|rsync|copy-item|move-item|cpi)\b([^|;&\n]*)")
SECRET_VAR = r"\$\{?(?:env:)?[A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD|PWD|CREDENTIALS?)\b"
PRINTS_ENV = re.compile(
    r"(?:^|[;&|(]\s*)(?i:printenv|env|set|export\s+-p|(?:get-childitem|gci|dir|ls)\s+env:)\s*(?:$|[;&|)])"
    r"|(?i:\bprintenv)\s+[A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD|PWD|CREDENTIALS?)\b"
    r"|(?i:\b(?:echo|printf|print|write-output|write-host)\b)[^|;&\n]*" + SECRET_VAR)


def leaks_secret_file(cmd):
    """True when a shell command would print, copy or upload a .env file or a private key."""
    if re.search(r"(?i)\b" + READ_COMMANDS + r"\b[^|;&\n]*\.env\b(?!\.(?:example|sample|template))", cmd):
        return True
    for m in re.finditer(r"(?i)\b" + READ_COMMANDS + r"\b([^|;&\n]*)", cmd):
        for arg in m.group(1).split():
            name = arg.strip("'\"").replace("\\", "/").rsplit("/", 1)[-1]
            if any(c in name for c in "*?[") and (name.startswith(".") or "env" in name.lower()) \
                    and any(fnmatch.fnmatch(n, name) for n in ENV_NAMES):
                return True  # a wildcard such as .e* that matches .env
    if RUNS_CODE.search(cmd) and ENV_MENTION.search(cmd):
        return True
    for m in COPIES.finditer(cmd):
        args = [a.strip("'\"") for a in m.group(1).split() if not a.startswith("-")]
        if args and is_secret_file(args[0]):
            return True
    return bool(re.search(r"@[\"']?[^\s\"']*\.env\b(?!\.(?:example|sample|template))", cmd))


def is_placeholder(value):
    v = value.lower()
    if any(w in v for w in PLACEHOLDER_WORDS):
        return True
    return len(set(v)) <= 2  # "aaaaaaaa", "00000000"


def is_test_path(path):
    p = path.replace("\\", "/").lower()
    name = p.rsplit("/", 1)[-1]
    return (
        "/test/" in p or "/tests/" in p or "/fixtures/" in p or "/__tests__/" in p
        or name.startswith("test_") or ".test." in name or ".spec." in name or name.endswith("_test.py")
    )


def is_env_file(path):
    name = path.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if name.endswith(ENV_SAFE_SUFFIXES):
        return False
    return name == ".env" or name.startswith(".env.") or name.endswith(".env")


def is_secret_file(path):
    name = path.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return is_env_file(path) or name in SECRET_FILE_NAMES or name.endswith((".pem", ".p12", ".pfx"))


def redact(value):
    return value[:6] + "..." if len(value) > 6 else "***"


def find_secret(text, path=""):
    """Return (kind, redacted_value) for the first real-looking secret, or None."""
    low = text.lower()
    if not any(w in low for w in QUICK):
        return None
    for line in text.splitlines():
        low = line.lower()
        if ALLOW_MARK in line or not any(w in low for w in QUICK):
            continue
        for kind, pattern in PROVIDER_PATTERNS:
            m = re.search(pattern, line)
            if m and not is_placeholder(m.group(0)):
                return kind, redact(m.group(0))
        m = URL_PASSWORD.search(line)
        if m and not is_placeholder(m.group(1)) and m.group(1).lower() not in ("password", "pass", "pwd"):
            return "password inside a URL", redact(m.group(0))
        if not is_test_path(path):
            m = GENERIC.search(line)
            # ponytail: "letters + digits" heuristic; misses all-letter passwords, avoids flagging names like "bert-base"
            if m and not is_placeholder(m.group(1)) and re.search(r"\d", m.group(1)) and re.search(r"[A-Za-z]", m.group(1)):
                return "hardcoded secret", redact(m.group(1))
    return None


def deny(reason):
    """Block the tool call. `reason` goes to Claude; the systemMessage to the person."""
    return {
        "systemMessage": "askfirst blocked this: " + reason.split(". ")[0] + ".",
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        },
    }


SECRET_ADVICE = (
    "Put the real value in a .env file (listed in .gitignore), read it in code with an "
    "environment variable (os.environ / process.env), and add the variable NAME with an empty "
    "value to .env.example. If this is a false positive, add the comment askfirst:allow on that line."
)


def git(args, cwd):
    # GIT_OPTIONAL_LOCKS=0: never take the index lock, so this never blocks the person's own git.
    try:
        # core.fsmonitor=false: never run a command that a repo's own git config names.
        out = subprocess.run(["git", "-c", "core.fsmonitor=false"] + args, cwd=cwd or None, capture_output=True, text=True,
                             encoding="utf-8", errors="replace", timeout=5,
                             env=dict(os.environ, GIT_OPTIONAL_LOCKS="0"))
    except (OSError, subprocess.TimeoutExpired):  # no git, or a huge repo: skip this check
        return ""
    return out.stdout if out.returncode == 0 else ""


def read_text(path):
    try:
        if os.path.getsize(path) < 200_000:  # secrets live in small files; big ones are data
            with open(path, encoding="utf-8", errors="ignore") as f:
                return f.read()
    except OSError:
        pass
    return ""


def check_commit(cwd, cmd=""):
    # Claude Code stops a hook after 15s. Stop scanning after 5s, well before that.
    deadline = time.monotonic() + 5
    staged = git(["diff", "--cached", "--name-only"], cwd).splitlines()
    diff = git(["diff", "--cached", "-U0", "--no-color", "--no-ext-diff", "--no-textconv"], cwd)
    untracked = []
    # "git add . && git commit" runs as one command: this hook sees it before the add,
    # so also check what the add (or commit -a) is about to pick up.
    if re.search(r"\bgit\s+add\b", cmd) or re.search(r"\bcommit\b[^|;&\n]*\s(-[b-zA-Z]*a[a-zA-Z]*|--all)\b", cmd):
        untracked = git(["ls-files", "-o", "--exclude-standard"], cwd).splitlines()
        staged += git(["diff", "--name-only"], cwd).splitlines() + untracked
        diff += "\n" + git(["diff", "-U0", "--no-color", "--no-ext-diff", "--no-textconv"], cwd)
    bad = sorted({f for f in staged if is_secret_file(f)})
    if bad:
        return deny(
            "This commit would include a secrets file: " + ", ".join(bad) + ". "
            "Add it to .gitignore (and unstage it with git restore --staged <file> if needed), "
            "then commit again."
        )
    current = ""
    for line in diff.splitlines():
        if time.monotonic() > deadline:
            break
        if line.startswith("+++ "):
            current = line[6:] if line.startswith("+++ b/") else ""
        elif line.startswith("+") and not line.startswith("+++"):
            hit = find_secret(line[1:], current)
            if hit:
                return deny(
                    "The staged changes in %s contain a secret (%s: %s). Do not commit it. %s"
                    % (current or "a file", hit[0], hit[1], SECRET_ADVICE)
                )
    # ponytail: the person's own small new files, within the time budget. Dependency and
    # build folders are third-party code: their names are checked above, not their content.
    for f in untracked:
        if VENDOR_DIRS & set(f.split("/")):
            continue
        if time.monotonic() > deadline:
            break
        hit = find_secret(read_text(os.path.join(cwd or "", f)), f)
        if hit:
            return deny("The new file %s contains a secret (%s: %s). Do not commit it. %s"
                        % (f, hit[0], hit[1], SECRET_ADVICE))
    return None


def check(payload):
    tool = payload.get("tool_name", "")
    inp = payload.get("tool_input") or {}
    path = inp.get("file_path") or inp.get("notebook_path") or ""

    if tool == "Grep":
        path = inp.get("path") or ""
    if tool in ("Read", "Grep") and is_secret_file(path):
        return deny(
            "Reading %s would send the secrets inside it to the model. Do not read .env files "
            "or keys. Ask the person which variable names exist, or read .env.example instead." % path
        )

    if tool in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
        parts = [inp.get("content", ""), inp.get("new_string", ""), inp.get("new_source", "")]
        parts += [e.get("new_string", "") for e in inp.get("edits") or []]
        if is_env_file(path):
            return None  # .env is the right home for secrets
        hit = find_secret("\n".join(p for p in parts if p), path)
        if hit:
            return deny("This change puts a secret into %s (%s: %s). %s" % (path or "a file", hit[0], hit[1], SECRET_ADVICE))

    glob = (inp.get("glob") or "").replace("\\", "/").rsplit("/", 1)[-1]
    if tool == "Grep" and (glob.startswith(".") or "env" in glob.lower()) \
            and any(fnmatch.fnmatch(n, glob) for n in ENV_NAMES):
        return deny("Searching .env files would send the secrets inside them to the model. "
                    "Ask the person which variable names exist, or read .env.example instead.")

    if tool in ("Bash", "PowerShell"):
        cmd = inp.get("command", "")
        if leaks_secret_file(cmd):
            return deny("This command prints or copies a .env file or key, which sends its secrets "
                        "to the model. Check that a variable exists without printing its value, "
                        "or ask the person.")
        if PRINTS_ENV.search(cmd):
            return deny("This command prints secret environment variables, which sends them to the "
                        "model. Check that a variable is set without printing its value, for "
                        "example: test -n \"$NAME\" && echo set.")
        for m in re.finditer(r"\bgit\s+add\b([^|;&\n]*)", cmd):
            if any(is_secret_file(t.strip("'\"")) for t in m.group(1).split()):
                return deny("Do not add .env files or keys to git. Add .env to .gitignore and "
                            "commit .env.example instead.")
        hit = find_secret(cmd)
        if hit:
            return deny("This command contains a secret (%s: %s). %s" % (hit[0], hit[1], SECRET_ADVICE))
        if re.search(r"\bgit\b[^|;&\n]*\bcommit\b", cmd):
            return check_commit(payload.get("cwd"), cmd)
    return None


def main():
    try:
        raw = sys.stdin.buffer.read().decode("utf-8", "replace")
        if not raw.strip():
            return
        result = check(json.loads(raw))
        if result:
            print(json.dumps(result))
    except Exception as exc:  # fail open: never block all work because the guard broke
        print("askfirst guard error (allowed the action): %s" % exc, file=sys.stderr)


if __name__ == "__main__":
    main()
