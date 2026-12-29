<p align="center">
  <img src="assets/logo.png" alt="UNPWNED" width="200" />
</p>

<h1 align="center">slopsquat-guard</h1>

<p align="center">
  Block AI-hallucinated and freshly-squatted packages before they reach <code>npm install</code>, <code>npx</code> or <code>pip install</code>.
  <br/>
  A pre-tool-use hook for <strong>Claude Code</strong>, by <a href="https://unpwned.io">UNPWNED</a>.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/license-MIT-22c55e" alt="MIT" />
  <img src="https://img.shields.io/badge/python-3.8+-blue" alt="Python 3.8+" />
  <img src="https://img.shields.io/badge/by-UNPWNED-22c55e" alt="UNPWNED" />
</p>

---

```
┌──────────────────────────────────────────────────────────────────┐
│ Slopsquatting guard - install BLOCKED                            │
│                                                                  │
│   [npm:react-codeshyft] package does not exist on npm            │
│                                                                  │
│ If this is a real package you trust, run the install yourself    │
│ in a terminal.                                                   │
└──────────────────────────────────────────────────────────────────┘
```

## What is slopsquatting?

[Slopsquatting](https://en.wikipedia.org/wiki/Slopsquatting) is when an LLM (Cursor, Claude, Copilot, ChatGPT) confidently recommends a package name that does not exist. Attackers have started monitoring common AI hallucinations and registering those names on npm or PyPI with malware inside.

A [2025 USENIX Security study](https://arxiv.org/abs/2406.10279) found that **19.7%** of LLM-suggested packages are hallucinated, and **43%** of those names came back in all 10 repeated runs - perfect targets for attackers. In January 2026 a researcher found `react-codeshift` (an LLM mashup of `jscodeshift` + `react-codemod`) [referenced in 237 GitHub repositories](https://www.aikido.dev/blog/agent-skills-spreading-hallucinated-npx-commands). It had spread as an `npx` command inside AI-written agent skills, and nobody owned the name until the researcher claimed it.

This hook intercepts package install commands proposed by Claude Code, runs six checks against the public registries, and blocks anything that smells like slopsquatting before the install runs.

## What it catches

| # | Layer | Action |
|---|---|---|
| 1 | **Existence** | Block if the package is not in the registry |
| 2 | **Age** | Block if created within the last 7 days |
| 3 | **Downloads** | Block if < 30 days old AND fewer than 1,000 weekly downloads |
| 4 | **Typosquat** | Warn if the name is within Levenshtein distance 2 of a popular package and the package is not well established itself |
| 5 | **Single-maintainer-new** | Warn on a new npm package with one solo maintainer |
| 6 | **Deprecation** | Warn if the latest version is marked deprecated or yanked |

Layers 3 and 5 are npm only, because PyPI does not publish that data in its package API. Warnings do not stop the install. They are shown to you and passed to Claude.

Commands it checks, in both the Bash and PowerShell tools:

| Ecosystem | Commands |
|---|---|
| npm registry | `npm install`, `npm exec`, `npx`, `pnpm add`, `pnpm dlx`, `yarn add`, `yarn dlx`, `bun add`, `bunx` |
| PyPI | `pip install`, `python -m pip install`, `uv add`, `uv pip install`, `uv tool install`, `uvx`, `uv run --with`, `pipx install`, `pipx run`, `poetry add` |

Local paths, git URLs, and `npx` tools already installed in the project are skipped.

## Install (one command)

```bash
curl -fsSL https://raw.githubusercontent.com/razazu/slopsquat-guard/main/install.sh | bash
```

Or, to inspect first (recommended for a security tool):

```bash
git clone https://github.com/razazu/slopsquat-guard.git
cd slopsquat-guard
./install.sh
```

The installer:

1. Copies `slopsquat-guard.py` to `~/.claude/hooks/` (the one-line install downloads it from this repo first)
2. Registers the hook under `PreToolUse` in `~/.claude/settings.json`
3. Backs up your existing `settings.json` first

It needs Python 3.8+ and a Bash shell (Git Bash on Windows).

**Updating:** run the same install command again. Versions installed before December 30, 2026 check fewer commands and miss pinned packages such as `pip install name==1.0`.

## Test it

```bash
# 1. Try to install a package that does not exist
echo '{"tool_name":"Bash","tool_input":{"command":"npm install fake-pkg-12345"}}' \
  | python3 ~/.claude/hooks/slopsquat-guard.py
# -> exit 2, BLOCKED

# 2. A real package
echo '{"tool_name":"Bash","tool_input":{"command":"npm install react"}}' \
  | python3 ~/.claude/hooks/slopsquat-guard.py
# -> exit 0, allowed
```

To run the automated tests from a clone:

```bash
python3 -m unittest discover -s tests
```

## Configuration

Tweak the constants at the top of `slopsquat-guard.py`:

```python
TIMEOUT_SECONDS               = 5      # registry call timeout
TOTAL_SECONDS                 = 20     # time limit for all checks of one command
MIN_WEEKLY_DOWNLOADS          = 1000   # threshold for "obscure" packages
NEW_PACKAGE_DAYS              = 30     # cutoff for "new" packages
DANGER_DAYS                   = 7      # cutoff for "high-risk new" (auto-block)
TYPOSQUAT_DISTANCE            = 2      # max edit distance to flag a typosquat
ESTABLISHED_WEEKLY_DOWNLOADS  = 50000  # npm: no typosquat warning above this
ESTABLISHED_DAYS              = 365    # PyPI: no typosquat warning above this age
```

The popular-package allowlists for typosquat similarity (`POPULAR_NPM`, `POPULAR_PYPI`) live in the same file. Add your own internal package names there if you want them protected.

## Limitations

- npm maintainer account-age check requires a dedicated API that npm does not expose publicly. Currently we approximate with "single maintainer + new package" as a softer signal.
- Damerau-Levenshtein (transposition cost = 1) is not implemented; current implementation is plain Levenshtein with distance 2 to catch most adjacent-character swaps.
- Local installs (`npm install ./local-pkg`), git URLs, and tarballs are not analyzed. The hook silently skips them.
- Packages listed in a file (`package.json`, `requirements.txt`, lockfiles), installs inside scripts, and `npm create` are not analyzed. Only names written in the command itself are checked.
- Names that exist only in a private registry are blocked, because they are missing from the public one. Run those installs yourself.
- If a registry is unreachable or too slow, the install is allowed with a warning.

## Related: check skills before you install them

slopsquat-guard checks the **packages** your agent installs. The [UNPWNED Skill Scanner](https://www.unpwned.io/skill-scanner?utm_source=github&utm_medium=repository&utm_campaign=slopsquat_guard) checks the **skills** you give it: hidden instructions, credential access, and risky scripts. It is free and needs no signup. The [skill review guide](https://github.com/razazu/unpwned-skill-scanner) has a checklist and exercises for reviewing a skill yourself.

## License

MIT. See [LICENSE](LICENSE).

## About

Built and maintained by [Raz Azulay](https://github.com/razazu) at [UNPWNED](https://unpwned.io) - passive web security scanner for indie hackers, vibe coders, and developers shipping AI-built apps.

If this saved your `.env`, throw a star.
