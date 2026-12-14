# askfirst

**Claude asks first, then builds safe.** A Claude Code plugin for people who build apps with Claude but are not developers.

You say "build me an app that...". Without help, Claude starts writing code straight away, guesses what you meant, and sometimes pastes your API key right into the code. askfirst changes that:

1. **It asks first.** 5 to 8 plain-English questions, one at a time, each with a suggested answer: who will use it, what data it keeps, does it touch money, what is the worst thing that could go wrong.
2. **It writes a one-page plan** (`PLAN.md`): what version 1 does, what it does not do yet, where the secrets live, and the rough cost. You say yes before any code is written.
3. **It builds with safe defaults.** Simple setup, ready-made login and payments instead of hand-built ones, input checks, usage limits on anything public or paid, and no extra code that nobody asked for.
4. **A guard stops secrets from leaking.** This is real code, not a polite request (details below).
5. **It ends with an honest report**: what works, how it was tested, and what was **not** checked.
6. **Optional: plain-English answers.** A "Plain English" style makes every reply short, direct and jargon-free.

## Install

In Claude Code:

```
/plugin marketplace add Shadab8989/askfirst
/plugin install askfirst@askfirst
```

Or from a terminal:

```
claude plugin marketplace add Shadab8989/askfirst
claude plugin install askfirst@askfirst
```

Restart Claude Code. Then start any new project ("build me a booking site for my salon"), or type `/askfirst:askfirst`.

**Plain English answers (optional):** run `/output-style askfirst:plain`. Claude then answers first, keeps it short, uses everyday words and explains any tech word in brackets. In the desktop app, set `"outputStyle": "askfirst:plain"` in `.claude/settings.local.json`. Switch back any time with `/output-style default`.

Needs **Python 3.9+** on your computer (`python3 --version` or `python --version`). If Python is missing, the questions and plan still work, but the guard cannot run.

## The guard

A `PreToolUse` hook (`hooks/guard.py`) checks every file write, file read and shell command **before** Claude runs it. It blocks:

| Claude tries to... | What happens |
|---|---|
| Write an API key, token, private key, or password into code | Blocked. Claude is told to use `.env` and an environment variable instead. |
| Read your `.env` file (or a private key): the Read tool, `cat`, `grep`, PowerShell `Get-Content`, a `python -c` one-liner, copying it, or uploading it with `curl` | Blocked, because that would send your secrets to the model. |
| Print secret environment variables: `printenv`, `env`, `echo $OPENAI_API_KEY` | Blocked. Using them (`curl -H "Bearer $OPENAI_API_KEY"`) is fine. |
| `git add .env` (alone or with other files) | Blocked. |
| `git commit` with a `.env` file or a key in it, including `git add . && git commit` and `git commit -a` | Blocked, with the file name. |

It knows OpenAI, Anthropic, Stripe, AWS, GitHub, Slack and Google key formats, private keys, passwords inside database URLs, and generic `password = "..."` lines. Placeholders like `your-api-key-here` and code like `os.environ["KEY"]` pass. Messages never repeat the full secret.

**False positive?** Add `askfirst:allow` as a comment on that line.

Why this matters: AI-assisted commits leak secrets at about twice the rate of human-only commits, 3.2% vs 1.5% ([Cloud Security Alliance research note](https://labs.cloudsecurityalliance.org/research/csa-research-note-ai-generated-code-security-vibe-coding-202/)). People have reported Claude Code committing keys ([anthropics/claude-code#2142](https://github.com/anthropics/claude-code/issues/2142)).

## Honest limits

- The guard uses patterns. It catches common key formats, not every possible secret. It is a seatbelt, not a full security review.
- It checks each action on its own, so a determined trick can still get past it, for example a script saved to a file first and run later. Searching a whole folder can also show a `.env` that is not in `.gitignore`, which is why askfirst creates `.gitignore` before anything else.
- If the guard itself crashes, it lets the action through and prints a warning, so a bug never locks you out of your project.
- To stay fast, the commit check reads new files under 200 KB for at most 5 seconds, and skips the content of `node_modules`, `vendor`, `dist` and `build` (their file names are still checked). A normal check takes well under a second.
- It only ever blocks. It never approves an action for you, never sends anything over the network, and never changes your files or git.
- The hook command uses `||` to try `python3`, then `python`. Windows users need Git Bash (it comes with Git for Windows), which is what Claude Code normally uses for hooks.
- The questions, plan and Plain English style are instructions to Claude. Claude follows them well, but they are not enforced the way the guard is.

## How it is built

```
.claude-plugin/plugin.json        plugin manifest
.claude-plugin/marketplace.json   lets you install straight from this repo
skills/askfirst/SKILL.md          the questions, plan, build rules, final report
output-styles/plain.md            optional short, simple-words answer style
hooks/hooks.json                  registers the guard for Read, Grep, Write, Edit, MultiEdit, NotebookEdit, Bash, PowerShell
hooks/guard.py                    the guard: Python standard library only, no installs
tests/test_guard.py               pytest: secrets, safe code, .env reads, real git commits
```

Run the tests:

```
pip install pytest
pytest -q
```

CI runs them on Linux and Windows, Python 3.9 to 3.14.

## Contributing

Found a key format it misses, or a false positive? Open an issue with a **fake** example. Please never paste a real key, even an old one.

## License

MIT
