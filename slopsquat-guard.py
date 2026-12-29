#!/usr/bin/env python3
"""
slopsquat-guard

PreToolUse hook for Claude Code that intercepts package install commands
and verifies the packages are not AI-hallucinated, freshly squatted, or
typosquats of popular packages.

Layers:
  1. Existence check        (registry says the package exists)
  2. Age check              (created < 7 days = block, < 30 days + low downloads = block)
  3. Downloads check        (new package with few weekly downloads = block)
  4. Typosquat similarity   (close name match to a popular package = warn)
  5. Single-maintainer-new  (one maintainer + new package = warn)
  6. Deprecation check      (package marked deprecated or yanked = warn)

Exit codes:
  0 -> allow (warnings are printed as hook JSON for the user and Claude)
  2 -> block (stderr shown to Claude)

Repo:    https://github.com/razazu/slopsquat-guard
License: MIT
By:      UNPWNED (https://unpwned.io) - Raz Azulay
"""
import gzip
import json
import os
import re
import sys
import urllib.request
import urllib.error
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import datetime, timezone

TIMEOUT_SECONDS = 5
TOTAL_SECONDS = 20
PARALLEL_CHECKS = 12
MIN_WEEKLY_DOWNLOADS = 1000
ESTABLISHED_WEEKLY_DOWNLOADS = 50000
ESTABLISHED_DAYS = 365
NEW_PACKAGE_DAYS = 30
DANGER_DAYS = 7
TYPOSQUAT_DISTANCE = 2   # up to 2 char edits (catches swap+typo)
TYPOSQUAT_MIN_LEN = 4    # only meaningful for names long enough to be confused

# Top npm packages: best-effort static list of common typo targets.
# Kept short and high-impact; covers the names attackers go after most.
POPULAR_NPM = {
    "react", "react-dom", "lodash", "axios", "express", "next", "vue",
    "svelte", "typescript", "webpack", "vite", "esbuild", "tailwindcss",
    "prisma", "graphql", "redux", "rxjs", "underscore", "moment", "dayjs",
    "zod", "yup", "joi", "ajv", "uuid", "nanoid", "bcrypt", "bcryptjs",
    "jsonwebtoken", "passport", "cors", "helmet", "dotenv", "chalk",
    "commander", "yargs", "inquirer", "ora", "execa", "mocha", "jest",
    "vitest", "chai", "sinon", "eslint", "prettier", "husky", "lint-staged",
    "supabase", "firebase", "stripe", "pg", "mysql", "mongoose", "redis",
    "ioredis", "socket.io", "ws", "node-fetch", "got", "request", "cheerio",
    "puppeteer", "playwright", "winston", "pino", "morgan", "debug",
    "fs-extra", "glob", "rimraf", "minimist", "qs", "form-data",
    "@types/node", "@types/react", "@types/express", "@types/lodash",
}
POPULAR_PYPI = {
    "requests", "numpy", "pandas", "scipy", "matplotlib", "django", "flask",
    "fastapi", "pydantic", "sqlalchemy", "boto3", "pyyaml", "click",
    "rich", "httpx", "aiohttp", "celery", "redis", "psycopg2",
    "beautifulsoup4", "lxml", "selenium", "playwright", "pillow",
    "pytest", "tox", "black", "flake8", "mypy", "ruff", "twine",
    "torch", "tensorflow", "transformers", "openai", "anthropic",
}

SHELL_TOOLS = {"Bash", "PowerShell", "Monitor"}

NPM_INSTALL_VERBS = [
    (verb,) for verb in (
        "install", "i", "add", "in", "ins", "inst", "insta", "instal",
        "isnt", "isnta", "isntal", "isntall",
    )
]
NODE_TOOLS = {
    "npm": {"install": NPM_INSTALL_VERBS, "run": [("exec",), ("x",)]},
    "pnpm": {"install": [("add",), ("install",), ("i",)], "run": [("dlx",)]},
    "yarn": {"install": [("add",), ("global", "add")], "run": [("dlx",)]},
    "bun": {"install": [("add",), ("a",), ("install",), ("i",)], "run": [("x",)]},
    "npx": {"run": [()]},
    "pnpx": {"run": [()]},
    "bunx": {"run": [()]},
}
PYTHON_TOOLS = {
    "pip": {"install": [("install",)]},
    "uv": {
        "install": [("add",), ("pip", "install"), ("tool", "install")],
        "run": [("tool", "run")],
        "with": [("run",)],
    },
    "uvx": {"run": [()]},
    "pipx": {"install": [("install",)], "run": [("run",)]},
    "poetry": {"install": [("add",)]},
}
NODE_VALUE_FLAGS = {
    "--prefix", "-C", "--dir", "--cwd", "--filter", "-F", "--registry", "--tag",
    "--cache", "--userconfig", "--globalconfig", "--loglevel", "--reporter",
    "--save-prefix", "--before", "--install-strategy", "--otp", "--os", "--cpu",
    "--libc", "--store-dir", "--modules-folder", "--backend", "--config",
}
NPM_VALUE_FLAGS = NODE_VALUE_FLAGS | {"-w", "--workspace", "--omit", "--include"}
PYTHON_VALUE_FLAGS = {
    "-r", "--requirement", "--requirements", "-c", "--constraint", "--constraints",
    "-e", "--editable", "-t", "--target", "-i", "--index-url", "--extra-index-url",
    "--index", "--default-index", "-f", "--find-links", "--trusted-host",
    "--platform", "--python-version", "--python-platform", "--implementation",
    "--abi", "--root", "--prefix", "--src", "--upgrade-strategy", "--progress-bar",
    "--cache-dir", "--timeout", "--retries", "--log", "--proxy", "--cert",
    "--client-cert", "--exists-action", "--no-binary", "--only-binary", "--report",
    "-C", "--config-settings", "--config-setting", "--use-feature", "-p", "--python",
    "--group", "-G", "--optional", "--extra", "--extras", "-E", "--directory",
    "--project", "-P", "--package", "--script", "--tag", "--branch", "--rev",
    "--marker", "--markers", "--bounds", "--exclude-newer", "--resolution",
    "--prerelease", "--link-mode", "--env-file", "--with-requirements",
    "--with-editable", "--source", "--pip-args", "--suffix", "--preinstall",
    "--from", "--with", "--spec",
}
NODE_RUN_VALUE_FLAGS = {"-p", "--package", "-c", "--call"}
RUN_PACKAGE_FLAGS = {"node": {"-p", "--package"}, "python": {"--from", "--spec"}}

MAX_WRAPPER_WORDS = 200
TEXT_COMMANDS = {
    "echo", "printf", "git", "grep", "egrep", "rg", "man", "which", "type",
    "write-output", "write-host",
}
NPM_NAME = re.compile(r"^(@[A-Za-z0-9~_.-]+/[A-Za-z0-9~_.-]+|[A-Za-z0-9_][A-Za-z0-9~_.-]*)(?:@(.*))?$")
PYPI_NAME = re.compile(r"^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[[^\]]*\])?\s*(?:[=<>!~;@,].*)?$")
NPM_ARCHIVES = (".tgz", ".tar", ".tar.gz")
PYTHON_ARCHIVES = (".whl", ".zip", ".tar.gz", ".tar.bz2")


def http_json(url):
    req = urllib.request.Request(url, headers={
        "User-Agent": "slopsquat-guard/2.1",
        "Accept-Encoding": "gzip",
    })
    with urllib.request.urlopen(req, timeout=TIMEOUT_SECONDS) as resp:
        body = resp.read()
        if resp.headers.get("Content-Encoding") == "gzip":
            body = gzip.decompress(body)
    return json.loads(body.decode("utf-8"))


def split_commands(command, powershell=False):
    """Split shell text into simple commands, each a list of unquoted words."""
    commands = []
    escape = "`" if powershell else "\\"
    separators = ";|&()" if powershell else ";|&()`"
    size = len(command)

    def skip_heredocs(i, heredocs):
        for delimiter, strip_tabs in heredocs:
            while i < size:
                end = command.find("\n", i)
                end = size if end < 0 else end
                line = command[i:end].rstrip("\r")
                i = end + 1
                if (line.lstrip("\t") if strip_tabs else line) == delimiter:
                    break
        return i

    def parse(i, nested):
        words, word, skip_word, depth, heredocs = [], None, False, 0, []

        def end_word():
            nonlocal word, skip_word
            if word is None:
                return
            if skip_word:
                skip_word = False
            else:
                words.append(word)
            word = None

        def end_command():
            nonlocal words, skip_word
            end_word()
            skip_word = False
            if words:
                commands.append(words)
            words = []

        while i < size:
            ch = command[i]
            if ch == escape and i + 1 < size:
                if command.startswith("\r\n", i + 1):
                    i += 3
                    continue
                if command[i + 1] != "\n":
                    word = (word or "") + command[i + 1]
                i += 2
            elif ch == "'":
                end = command.find("'", i + 1)
                end = size if end < 0 else end
                word = (word or "") + command[i + 1:end]
                i = end + 1
            elif ch == '"':
                word = word or ""
                i += 1
                while i < size and command[i] != '"':
                    if command.startswith("$(", i):
                        i = parse(i + 2, True)
                        word += "$"
                    elif command[i] == escape and i + 1 < size and (powershell or command[i + 1] in '$`"\\\n'):
                        word += command[i + 1]
                        i += 2
                    else:
                        word += command[i]
                        i += 1
                i += 1
            elif command.startswith("$(", i):
                i = parse(i + 2, True)
                word = (word or "") + "$"
            elif ch == "#" and word is None:
                end = command.find("\n", i)
                i = size if end < 0 else end
            elif command.startswith("&>", i):
                end_word()
                i += 1
            elif ch in "<>":
                if word is not None and word.isdigit():
                    word = None
                end_word()
                heredoc = re.compile(r"<<(-?)[ \t]*(['\"]?)([^\s;|&<>()'\"]+)\2").match(command, i)
                if command.startswith("<<<", i):
                    i += 3
                    skip_word = True
                elif heredoc and not powershell:
                    heredocs.append((heredoc.group(3).lstrip("\\"), bool(heredoc.group(1))))
                    i = heredoc.end()
                else:
                    while i < size and command[i] in "<>&|":
                        i += 1
                    skip_word = True
            elif ch == "\n":
                end_command()
                i = skip_heredocs(i + 1, heredocs)
                heredocs = []
            elif ch in separators:
                end_command()
                i += 1
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    if nested and depth == 0:
                        return i
                    depth -= 1
            elif ch.isspace():
                end_word()
                i += 1
            else:
                word = (word or "") + ch
                i += 1
        end_command()
        return i

    parse(0, False)
    return commands


def program_name(word):
    name = re.split(r"[\\/]", word)[-1].lower()
    return re.sub(r"\.(exe|cmd|bat|ps1)$", "", name)


def nested_shell(words):
    """Return (text, is_powershell) for commands such as bash -c "..."."""
    name = program_name(words[0])
    for i, word in enumerate(words[1:], 1):
        flag = word.lower()
        if name in ("bash", "sh", "zsh", "dash") and re.match(r"^-[a-z]*c$", flag):
            return " ".join(words[i + 1:i + 2]), False
        if name in ("powershell", "pwsh") and flag in ("-c", "-command"):
            return " ".join(words[i + 1:]), True
        if name == "cmd" and flag in ("/c", "//c"):
            return " ".join(words[i + 1:]), True
    return None


def read_args(args, value_flags, limit=None):
    """Split arguments into positionals and (flag, value) pairs."""
    positionals, flags = [], []
    only_positionals = False
    i = 0
    while i < len(args) and (limit is None or len(positionals) < limit):
        arg = args[i]
        i += 1
        if only_positionals or not arg.startswith("-") or arg == "-":
            positionals.append(arg)
        elif arg == "--":
            only_positionals = True
        else:
            flag, has_value, value = arg.partition("=")
            if flag in value_flags:
                if not has_value and i < len(args):
                    value = args[i]
                    i += 1
                flags.append((flag, value))
    return positionals, flags


def requested_specs(words):
    """Return (ecosystem, install specs, one-off runner spec or None) for one command."""
    name, args = program_name(words[0]), words[1:]
    if re.match(r"^(python|pypy|py)[\d.]*w?$", name):
        while args and args[0].startswith("-") and args[0] != "-m":
            args = args[1:]
        if len(args) < 2 or args[0] != "-m":
            return None
        name, args = args[1], args[2:]
    if re.match(r"^pip[\d.]*$", name):
        name = "pip"

    if name in NODE_TOOLS:
        ecosystem, verbs = "node", NODE_TOOLS[name]
        value_flags = NPM_VALUE_FLAGS if name in ("npm", "npx") else NODE_VALUE_FLAGS
    elif name in PYTHON_TOOLS:
        ecosystem, verbs, value_flags = "python", PYTHON_TOOLS[name], PYTHON_VALUE_FLAGS
    else:
        return None

    if name == "yarn" and "workspace" in args[:3]:
        at = args.index("workspace")
        args = args[:at] + args[at + 2:]

    positionals, flags = read_args(args, value_flags)
    extra = [spec for flag, value in flags if flag == "--with" for spec in value.split(",")]
    for verb in verbs.get("install", []):
        if tuple(positionals[:len(verb)]) == verb:
            return ecosystem, positionals[len(verb):] + extra, None
    if ecosystem == "node":
        value_flags = value_flags | NODE_RUN_VALUE_FLAGS
    for verb in verbs.get("run", []):
        positionals, flags = read_args(args, value_flags, len(verb) + 1)
        if tuple(positionals[:len(verb)]) != verb:
            continue
        extra = [spec for flag, value in flags if flag == "--with" for spec in value.split(",")]
        named = [value for flag, value in flags if flag in RUN_PACKAGE_FLAGS[ecosystem]]
        if named:
            return ecosystem, named + extra, None
        return ecosystem, extra, (positionals[len(verb):] or [None])[0]
    for verb in verbs.get("with", []):
        positionals, flags = read_args(args, value_flags, len(verb) + 1)
        if tuple(positionals[:len(verb)]) == verb:
            return ecosystem, [s for f, v in flags if f == "--with" for s in v.split(",")], None
    return None


def npm_package(spec):
    """Return the registry package name of an npm spec, or None for other sources."""
    if spec.startswith("npm:"):
        return npm_package(spec[4:])
    match = NPM_NAME.match(spec)
    if not match or spec.lower().endswith(NPM_ARCHIVES):
        return None
    name, version = match.group(1), match.group(2) or ""
    if version.startswith("npm:"):
        return npm_package(version)
    if ":" in version or "/" in version:
        return None
    return name


def pypi_package(spec):
    """Return the PyPI package name of a requirement, or None for other sources."""
    spec = spec.strip()
    if "://" in spec or spec.lower().endswith(PYTHON_ARCHIVES):
        return None
    match = PYPI_NAME.match(spec)
    return match.group(1) if match else None


def change_directory(cwd, target):
    if os.name == "nt":
        target = re.sub(r"^/([A-Za-z])(?=/|$)", r"\1:/", target)
    return os.path.normpath(os.path.join(cwd, os.path.expanduser(target)))


def is_installed_locally(name, cwd):
    folder = cwd
    while True:
        modules = os.path.join(folder, "node_modules")
        if os.path.exists(os.path.join(modules, ".bin", name)) or os.path.exists(os.path.join(modules, name)):
            return True
        parent = os.path.dirname(folder)
        if parent == folder:
            return False
        folder = parent


def registry_packages(ecosystem, specs, runner, cwd):
    if runner and not (ecosystem == "node" and is_installed_locally(runner, cwd)):
        specs = specs + [runner]
    if ecosystem == "node":
        return [("npm", name) for name in map(npm_package, specs) if name]
    return [("pip", name) for name in map(pypi_package, specs) if name]


def find_packages(command, powershell, cwd, depth=0):
    """Return ordered, unique (registry, package) pairs that the command would fetch."""
    found = []
    for words in split_commands(command, powershell):
        if program_name(words[0]) in TEXT_COMMANDS:
            continue
        if program_name(words[0]) in ("cd", "pushd", "set-location") and len(words) == 2:
            cwd = change_directory(cwd, words[1])
            continue
        for start in range(min(len(words), MAX_WRAPPER_WORDS)):
            inner = nested_shell(words[start:]) if depth < 3 else None
            if inner:
                found.extend(find_packages(inner[0], inner[1], cwd, depth + 1))
            request = requested_specs(words[start:])
            if request:
                found.extend(registry_packages(*request, cwd))
    return list(dict.fromkeys(found))


def levenshtein(a, b, max_distance=2):
    """Compact Levenshtein with early-exit when above max_distance."""
    if abs(len(a) - len(b)) > max_distance:
        return max_distance + 1
    if len(a) > len(b):
        a, b = b, a
    prev = list(range(len(a) + 1))
    for i, cb in enumerate(b, 1):
        curr = [i]
        min_in_row = i
        for j, ca in enumerate(a, 1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[-1] + 1, prev[j] + 1, prev[j - 1] + cost))
            if curr[-1] < min_in_row:
                min_in_row = curr[-1]
        if min_in_row > max_distance:
            return max_distance + 1
        prev = curr
    return prev[-1]


def find_typosquat(name, popular_set):
    """Return (popular_name, distance) if `name` is suspiciously close to a popular pkg."""
    if name in popular_set:
        return None
    if len(name) < TYPOSQUAT_MIN_LEN:
        return None
    best = None
    for pop in popular_set:
        d = levenshtein(name, pop, max_distance=TYPOSQUAT_DISTANCE)
        if d <= TYPOSQUAT_DISTANCE and d > 0:
            if best is None or d < best[1]:
                best = (pop, d)
    return best


def lookalike_warning(match):
    return ("warn", f"name is {match[1]} character(s) off from popular package '{match[0]}'")


def weekly_npm_downloads(pkg):
    try:
        url = f"https://api.npmjs.org/downloads/point/last-week/{urllib.parse.quote(pkg, safe='@/')}"
        return http_json(url).get("downloads", 0)
    except Exception:
        return None


def check_npm(pkg):
    """Returns list of (severity, message). severity in {'block','warn'}."""
    issues = []
    lookalike = find_typosquat(pkg, POPULAR_NPM)

    try:
        meta = http_json(f"https://registry.npmjs.org/{urllib.parse.quote(pkg, safe='@/')}")
    except urllib.error.HTTPError as e:
        if lookalike:
            issues.append(lookalike_warning(lookalike))
        if e.code == 404:
            issues.append(("block", "package does not exist on npm"))
        else:
            issues.append(("warn", f"npm registry error ({e.code})"))
        return issues
    except Exception as e:
        issues.append(("warn", f"could not reach npm registry ({type(e).__name__})"))
        return issues

    versions = meta.get("versions") or {}
    if not versions:
        issues.append(("block", "package has no published versions on npm"))
        return issues

    latest = (meta.get("dist-tags") or {}).get("latest")
    if (versions.get(latest) or {}).get("deprecated"):
        issues.append(("warn", "latest version is marked deprecated on npm"))

    age_days = None
    created = (meta.get("time") or {}).get("created")
    if created:
        try:
            created_dt = datetime.fromisoformat(created.replace("Z", "+00:00"))
            age_days = (datetime.now(timezone.utc) - created_dt).days
        except ValueError:
            pass

    is_new = age_days is not None and age_days <= NEW_PACKAGE_DAYS
    downloads = weekly_npm_downloads(pkg) if is_new or lookalike else None

    if lookalike and (downloads is None or downloads < ESTABLISHED_WEEKLY_DOWNLOADS):
        issues.append(lookalike_warning(lookalike))

    if is_new and age_days <= DANGER_DAYS:
        issues.append(("block", f"package created {age_days} day(s) ago - high slopsquatting risk"))
    elif is_new and downloads is not None and downloads < MIN_WEEKLY_DOWNLOADS:
        issues.append(("block", f"only {age_days} days old with {downloads} weekly downloads"))
    elif is_new:
        shown = "?" if downloads is None else downloads
        issues.append(("warn", f"only {age_days} days old (weekly downloads: {shown})"))

    if is_new and len(meta.get("maintainers") or []) == 1:
        issues.append(("warn", "single maintainer on a new package - verify reputation"))

    return issues


def check_pypi(pkg):
    issues = []

    lookalike = find_typosquat(pkg.lower(), POPULAR_PYPI)

    try:
        meta = http_json(f"https://pypi.org/pypi/{urllib.parse.quote(pkg)}/json")
    except urllib.error.HTTPError as e:
        if lookalike:
            issues.append(lookalike_warning(lookalike))
        if e.code == 404:
            issues.append(("block", "package does not exist on PyPI"))
        else:
            issues.append(("warn", f"PyPI error ({e.code})"))
        return issues
    except Exception as e:
        issues.append(("warn", f"could not reach PyPI ({type(e).__name__})"))
        return issues

    info = meta.get("info") or {}
    if info.get("yanked"):
        issues.append(("warn", "package marked as yanked on PyPI"))

    releases = meta.get("releases", {})
    if not releases:
        issues.append(("block", "package has no releases on PyPI"))
        return issues

    earliest = None
    for ver, files in releases.items():
        for f in files or []:
            ts = f.get("upload_time_iso_8601") or f.get("upload_time")
            if not ts:
                continue
            try:
                t = datetime.fromisoformat(ts.replace("Z", "+00:00"))
                if t.tzinfo is None:
                    t = t.replace(tzinfo=timezone.utc)
                if earliest is None or t < earliest:
                    earliest = t
            except ValueError:
                continue

    age_days = None
    if earliest:
        age_days = (datetime.now(timezone.utc) - earliest).days

    if lookalike and (age_days is None or age_days < ESTABLISHED_DAYS):
        issues.append(lookalike_warning(lookalike))

    if age_days is not None and age_days <= DANGER_DAYS:
        issues.append(("block", f"package uploaded {age_days} day(s) ago - high slopsquatting risk"))
    elif age_days is not None and age_days <= NEW_PACKAGE_DAYS:
        issues.append(("warn", f"only {age_days} days old"))

    return issues


def check_package(target):
    registry, pkg = target
    return check_npm(pkg) if registry == "npm" else check_pypi(pkg)


def check_all(targets):
    """Check packages in parallel. Returns (blocks, warnings) as printable lines."""
    pool = ThreadPoolExecutor(max_workers=PARALLEL_CHECKS)
    checks = [(target, pool.submit(check_package, target)) for target in targets]
    wait([future for _, future in checks], timeout=TOTAL_SECONDS)
    pool.shutdown(wait=False)

    blocks, warnings = [], []
    for (registry, pkg), future in checks:
        if not future.done():
            issues = [("warn", "check did not finish in time, package was not verified")]
        elif future.exception():
            issues = [("warn", f"check failed ({type(future.exception()).__name__}), package was not verified")]
        else:
            issues = future.result()
        for severity, message in issues:
            (blocks if severity == "block" else warnings).append(f"  [{registry}:{pkg}] {message}")
    return blocks, warnings


def main():
    try:
        payload = json.loads(sys.stdin.buffer.read().decode("utf-8"))
    except ValueError:
        return 0

    tool = payload.get("tool_name")
    command = (payload.get("tool_input") or {}).get("command")
    if tool not in SHELL_TOOLS or not command:
        return 0

    targets = find_packages(command, tool == "PowerShell", payload.get("cwd") or os.getcwd())
    if not targets:
        return 0

    blocks, warnings = check_all(targets)

    if blocks:
        lines = ["Slopsquatting guard - install BLOCKED", ""] + blocks
        if warnings:
            lines += ["", "Also flagged:"] + warnings
        lines += ["", "If this is a real package you trust, run the install yourself in a terminal."]
        print("\n".join(lines), file=sys.stderr)
        return 2

    if warnings:
        message = "\n".join(["Slopsquatting guard - warnings (allowed):"] + warnings)
        print(json.dumps({
            "systemMessage": message,
            "hookSpecificOutput": {"hookEventName": "PreToolUse", "additionalContext": message},
        }))
    return 0


if __name__ == "__main__":
    exit_code = main()
    sys.stdout.flush()
    sys.stderr.flush()
    os._exit(exit_code)
