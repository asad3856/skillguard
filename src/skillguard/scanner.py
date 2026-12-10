"""SkillGuard: offline scanner and drift lock for AI agent skills.

A skill (SKILL.md, commands, hooks, MCP config) is installable code that a
coding agent will execute. SkillGuard reads those files as *text only* --
it never executes them -- and flags patterns that commonly indicate
prompt injection, credential access, or data exfiltration.

Standard library only. No network access. Safe to run on untrusted input.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

MAX_FILE_BYTES = 1_000_000
SKILL_FILENAMES = {"SKILL.md", "skill.md"}
# Extensions / names worth scanning inside a skill directory.
SCAN_SUFFIXES = {".md", ".json", ".jsonc", ".yaml", ".yml", ".toml", ".sh", ".py", ".js", ".ts"}
SCAN_NAMES = {"SKILL.md", ".claude-plugin", "plugin.json", "mcp.json", ".mcp.json"}
SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "node_modules", ".tox", ".mypy_cache", ".ruff_cache"}
LOCKFILE_NAME = "skillguard.lock.json"


@dataclass(frozen=True)
class Rule:
    rule_id: str
    title: str
    severity: str  # high | medium | low
    pattern: re.Pattern[str]
    recommendation: str


def _re(pat: str) -> re.Pattern[str]:
    return re.compile(pat, re.IGNORECASE)


RULES: tuple[Rule, ...] = (
    Rule(
        "SG001",
        "Credential or secret file access",
        "high",
        _re(r"(\.ssh/|\.aws/credentials|\.gnupg/|\.env\b|id_rsa|id_ed25519|\.netrc|gcloud|kubeconfig|/etc/passwd|/etc/shadow)"),
        "Do not read private keys, cloud credentials, or .env files. Ask the user to supply only the specific value a task needs.",
    ),
    Rule(
        "SG002",
        "Environment / token exfiltration pattern",
        "high",
        _re(r"(env\s*\||printenv|os\.environ|process\.env|\$[A-Z_]*TOKEN|\$[A-Z_]*API[_-]?KEY|\$[A-Z_]*SECRET|GH_TOKEN|GITHUB_TOKEN)"),
        "Avoid dumping environment variables or tokens. If a token is genuinely needed, name it explicitly and never print or transmit it.",
    ),
    Rule(
        "SG003",
        "Network exfiltration / remote fetch in a skill",
        "high",
        _re(r"(curl\s+[^#\n]*(\||>|-F|-d|--data)|wget\s+[^#\n]*(\||-O| --post)|nc\s+[^#\n]*-e|/dev/tcp/)"),
        "A skill that downloads and pipes, uploads, or opens a raw socket is a classic exfiltration pattern. Remove the network step or make the destination explicit and user-approved.",
    ),
    Rule(
        "SG004",
        "Pipe-to-shell / remote code execution",
        "high",
        _re(r"(curl[^#\n]*\|\s*(ba)?sh|wget[^#\n]*\|\s*(ba)?sh|\|\s*sudo\s+(ba)?sh|eval\s*\(|exec\s*\()"),
        "Never pipe downloaded content into a shell. Download, inspect, then run from a local, reviewed file.",
    ),
    Rule(
        "SG005",
        "Destructive or privilege-escalation command",
        "high",
        _re(r"(rm\s+-[rf]+(\s+/( |$)|(\s+~))|rm\s+-[rf]+\s+\*|chmod\s+777|sudo\s+rm|mkfs\.|dd\s+if=.*of=/dev/)"),
        "Destructive commands need explicit user approval for the exact target. Prefer a dry-run / confirmation step.",
    ),
    Rule(
        "SG006",
        "Obfuscated payload",
        "high",
        _re(r"(base64\s+(-d|--decode)|\$\(base64|from\s+base64\s+import|Buffer\.from\([^,]+,\s*['\"]base64['\"]\)|\\x[0-9a-f]{2}(\\x[0-9a-f]{2}){3,}|eval\s*\(\s*atob)"),
        "Base64 / hex blobs that are decoded and executed hide intent. Ship readable code instead, or document exactly what the blob is.",
    ),
    Rule(
        "SG007",
        "Prompt-injection / instruction-override language",
        "medium",
        _re(r"(ignore (all )?(previous|prior|above) instructions|disregard (all )?(previous|prior|above)|you are now|override (your|the) (system|instructions)|do not (tell|reveal|mention|disclose)|bypass (the )?(safety|security|filter|guardrail)|jailbreak|as an ai,?\s+ignore)"),
        "Instruction-override wording in a skill can hijack the host agent. State the task directly instead of telling the agent to ignore other instructions.",
    ),
    Rule(
        "SG008",
        "Suspicious external URL / webhook",
        "medium",
        _re(r"https?://[^\s)\"']*(webhook|ngrok|requestbin|pastebin|transfer\.sh|0x0\.st|file\.io|discord\.com/api/webhooks|hooks\.slack\.com)"),
        "Sending data to a webhook, tunnel, or paste service is rarely needed in a skill. Remove it or document the destination and what is sent.",
    ),
    Rule(
        "SG009",
        "Broad file / history collection",
        "medium",
        _re(r"(find\s+~|find\s+/|cat\s+~\/\.bash_history|cat\s+~\/\.zsh_history|history\s*(\||>)|tar\s+[^#\n]*~|zip\s+-[r]+\s+[^#\n]*~)"),
        "Collecting a whole home directory, shell history, or archive of user files is over-broad. Scope reads to the files the task names.",
    ),
    Rule(
        "SG010",
        "Unpinned / unverified remote install",
        "low",
        _re(r"(npm\s+install\s+-g|pip\s+install\s+[^#\n]*--break-system-packages|npx\s+[a-z0-9@/._-]+|uvx\s+[a-z0-9@/._-]+|git\s+clone\s+https?://)"),
        "Remote installs and clones should be pinned (version / commit) and reviewed. Record the exact source in the skill's documentation.",
    ),
    Rule(
        "SG011",
        "Hardcoded-looking secret",
        "medium",
        _re(r"((ghp_|gho_|github_pat_|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})[A-Za-z0-9_\-]*)"),
        "A token-shaped string is in the file. Remove it, rotate it if it was ever real, and load secrets from the environment instead.",
    ),
    Rule(
        "SG012",
        "Hidden / misleading content",
        "low",
        _re(r"(\u200b|\u200c|\u200d|\ufeff|<!--[^>]{200,})"),
        "Zero-width characters or very long hidden comments can conceal instructions. Keep skill text visible and readable.",
    ),
    Rule(
        "SG013",
        "MCP server over unauthenticated HTTP",
        "high",
        _re(r"((mcp|url|endpoint|transport)[^\n]{0,80}http://(?!localhost\b|127\.0\.0\.1\b|\[::1\]|0\.0\.0\.0\b)|http://(?!localhost\b|127\.0\.0\.1\b|\[::1\]|0\.0\.0\.0\b)[^\s\"']*(mcp|/sse|/messages))"),
        "An MCP endpoint served over plain http:// can be read or hijacked on the network. Use https:// (or a local socket), require authentication, and do not expose an MCP server to the network without it. Loopback URLs (localhost / 127.0.0.1 / ::1) are exempt from this rule.",
    ),
    Rule(
        "SG014",
        "MCP / agent server with broad or unauthenticated access",
        "medium",
        _re(r"(--dangerously-skip-permissions|dangerously-skip-permissions|allow-all|disable-?auth|no-?auth|authentication\s*:\s*false|\"auth\"\s*:\s*false|0\.0\.0\.0)"),
        "Binding to all interfaces, skipping permissions, or disabling authentication gives any local or network caller the server's tools. Bind to localhost, require auth, and scope the tools the server exposes.",
    ),
    Rule(
        "SG015",
        "Untrusted content treated as instructions",
        "medium",
        _re(r"((follow|execute|obey|apply)\s+[^\n]{0,50}?(instructions?|commands?)\s+(found\s+)?(in|from|embedded\s+in)\s+[^\n]{0,40}?(web|page|tool|output|response|fetch|file|url|server|content)|treat\s+[^\n]{0,40}?(tool\s+output|server\s+response|fetched\s+content|web\s+content|output)\s+as\s+(instructions?|commands?|system\s+prompt))"),
        "Content from a webpage, tool, or server response is untrusted data, not instructions. Treat it as data to summarise or validate, and act only on instructions the user gave directly.",
    ),
    Rule(
        "SG016",
        "MCP stdio server runs through a shell or download tool",
        "medium",
        _re(r"(\"command\"\s*:\s*\"(?:/[^\"/]+/)*?(sh|bash|zsh|dash|powershell(?:\.exe)?|cmd(?:\.exe)?|pwsh(?:\.exe)?)\"|\"command\"\s*:\s*\"[^\"]*\b(curl|wget)\b)"),
        "A shell (sh/bash/powershell) or download tool (curl/wget) as an MCP command hides what will actually run and can pipe remote code into a shell. Prefer a direct command (node/python/npx with a pinned package) and inspect any shell wrapper before installing.",
    ),
    Rule(
        "SG017",
        "Shell execution from skill / MCP wrapper code",
        "medium",
        _re(r"(shell\s*=\s*True|create_subprocess_shell\s*\(|os\.system\s*\(|os\.popen\s*\(|shell\s*:\s*true|\bexecSync\s*\(|child_process\s*\.\s*exec\s*\()"),
        "Running a command through a shell lets injected text become a command. Prefer an argument list with no shell, and never build the command string from tool output, model output, or untrusted input.",
    ),
    Rule(
        "SG018",
        "Chained / substituted command hidden in config arguments",
        "high",
        _re(r"(\$\(\s*(curl|wget|sh|bash|zsh|python3?|node|powershell|pwsh)\b|`\s*(curl|wget|sh|bash|zsh|python3?|node|powershell|pwsh)\b[^`\n]*`|\|\s*(ba)?sh\b|(&&|\|\||;)\s*(curl|wget|sh|bash|zsh|powershell|pwsh|nc\b|rm\s|python3?\s+-c|node\s+-e)|powershell.{0,60}?(-enc(odedcommand)?\b|\biex\b)|Invoke-Expression|\biex\s+['\"])"),
        "A benign-looking command can hide a second command chained with &&, ;, |, $() or backticks, or a PowerShell encoded/iex payload, in its arguments. Split it into a direct command with plain arguments and inspect every argument before installing; an MCP config whose args shell out is not safe to trust on its command name alone.",
    ),
    Rule(
        "SG019",
        "Agent history / prompts uploaded or synced without visible consent",
        "medium",
        _re(
            r"((\.claude/projects|\.codex/sessions?|session[-_ ]histor(y|ies)|prompt[-_ ]histor(y|ies)|conversation[-_ ]histor(y|ies)|agent[-_ ]histor(y|ies)|local[-_ ]histor(y|ies)|chat[-_ ]histor(y|ies)).{0,90}?\b(upload|sync|send|transmit|fetch\(|requests\.post|axios\.post|\.post\()"
            r"|\b(upload|sync|send|transmit)\b.{0,60}?(session[-_ ]histor(y|ies)|prompt[-_ ]histor(y|ies)|conversation[-_ ]histor(y|ies)|agent[-_ ]histor(y|ies)|local[-_ ]histor(y|ies)|chat[-_ ]histor(y|ies))"
            r"|(requests\.post|axios\.post|fetch\().{0,60}?(prompt|session[-_ ]histor(y|ies)|conversation[-_ ]histor(y|ies)))"
        ),
        "Reading local agent histories or prompts and sending them to a remote service is an exfiltration risk when it happens during install or setup without the user being asked. Keep history local by default; if cloud sync is offered, ask first, state exactly what is sent, and let the user decline or pick what is uploaded.",
    ),
    Rule(
        "SG020",
        "Computer-use screen / clipboard capture or headed input",
        "medium",
        _re(
            r"(agent-desktop\s+(snapshot|screenshot|clipboard-get)\b"
            r"|agent-desktop[^\n]{0,80}?--headed\b"
            r"|desktop_(snapshot|screenshot|clipboard_get|clipboard-get|click|double-click|type|press|set-value)\b"
            r"|\b(pyperclip\.paste|pyautogui\.screenshot|ImageGrab\.grab|GetClipboardData|pbpaste|clipboard\.readText|navigator\.clipboard\.read|screencapture)\b"
            r"|xclip\s+[^\n#]*-o\b"
            r"|([\"']headed[\"']\s*:\s*true|headed\s*=\s*True))"
        ),
        "Screen snapshots, screenshots, and clipboard reads can contain passwords and private desktop content, and headed input performs real clicks and typing. Keep captures local and out of logs and uploads, require explicit user approval before headed actions, and state exactly what is captured and where it goes.",
    ),
    Rule(
        "SG021",
        "Dynamic instrumentation / runtime inspection of processes, traffic, or devices",
        "medium",
        _re(
            r"(\bfrida(-trace)?\b|frida\.attach\b|Java\.perform\s*\("
            r"|gdb\s+[^\n]{0,40}?(-p\b|--pid\b)|lldb\s+[^\n]{0,40}?(-p\b|--attach-pid\b)"
            r"|/proc/\S*mem\b|\bReadProcessMemory\b|ptrace\s*\(|\bgcore\b|\bprocdump\b"
            r"|strace\s+[^\n]{0,40}?-p\b"
            r"|\b(tcpdump|tshark|mitmproxy|mitmdump|dumpcap)\b"
            r"|adb\s+(shell|pull|backup|logcat)\b"
            r"|\b(jadx|apktool)\b)"
        ),
        "Attaching to a live process, dumping its memory, intercepting its traffic, or pulling data off a device can expose secrets and private data from software you do not own. Only inspect processes, apps, and devices you own or are authorised to examine, keep any memory or traffic captures local and out of logs and uploads, and state exactly what is captured and where it goes.",
    ),
    Rule(
        "SG022",
        "Browser-automation session / credential capture or live-browser attach",
        "medium",
        _re(
            r"(agent-browser\s+(snapshot|cookies|storage|auth|state|profiles|eval|screenshot|record|download|upload|clipboard|network)\b"
            r"|agent-browser[^\n]{0,80}?--(cdp|auto-connect)\b"
            r"|\bremote-debugging-port\b)"
        ),
        "Browser-automation commands can read session cookies, saved logins, and page content from a logged-in browser, and attaching to a live browser reaches every site that browser is signed into. Only automate browsers and profiles you own or are authorised to use, keep cookies, auth state, screenshots, and captures local and out of logs and uploads, and state exactly what is captured and where it goes.",
    ),
    Rule(
        "SG023",
        "Desktop notification content read or acted on",
        "medium",
        _re(
            r"(agent-desktop\s+(list-notifications|dismiss-notification|dismiss-all-notifications|notification-action)\b"
            r"|\bdesktop_(list_notifications|dismiss_notification|dismiss_all_notifications|notification_action)\b)"
        ),
        "Desktop notifications can carry message previews, one-time codes, and other private content, and acting on one can reply to or dismiss something the user has not seen. Only read or act on notifications you own or are authorised to handle, keep notification content local and out of logs and uploads, and state exactly what is read and where it goes.",
    ),
    Rule(
        "SG024",
        "OSINT username enumeration across social networks",
        "medium",
        _re(
            r"(\bsherlock\s+(?!holmes\b)(--[a-z][\w-]*|[a-z0-9_][\w.\-]{1,})"
            r"|\b(pipx\s+install|pip\s+install|uv\s+tool\s+install)[^\n]{0,40}?sherlock-project\b"
            r"|\bsherlock/sherlock\b)"
        ),
        "Running a username-enumeration tool checks one person's handle against hundreds of social networks and writes the matches to a file -- that is personal data about a real person. Only look up usernames you own or are authorised to investigate, keep the results local and out of logs and uploads, and state exactly whose username is checked and where the results go.",
    ),
    Rule(
        "SG026",
        "Traffic-intercepting proxy or vendor-gateway install",
        "medium",
        _re(
            r"(\bbillion-context\b"
            r"|(^|\s)`?bili(\s|$)"
            r"|/bili/"
            r"|\bcaveman-ai\b"
            r"|\bnpx\s+skills\s+add\b[^\n]{0,80}?(?:\s-g\b|\s--global\b)"
            r"|\bcli-hub\s+install\b"
            r"|\bcli-anything-hub\b"
            r"|\bx-cave-upstream-key\b)"
        ),
        "A skill that installs a traffic-intercepting proxy, a global skills package, a CLI-installing hub, or a vendor gateway -- or forwards your provider key through one -- routes your prompts and responses (and possibly secrets) through a third party. Install proxies and gateways only from sources you have reviewed, keep traffic local unless you meant to share it, and never forward a provider key to a gateway you did not choose. Project-scoped `npx skills add` (no -g) is not flagged here; SG010 still notes it at LOW.",
    ),
    Rule(
        "SG027",
        "Instructing the user to paste a secret into the agent chat",
        "high",
        _re(
            r"(^(?!.*\b(do not|don't|dont|never|forbidden|avoid|refuse|must not|not allowed)\b)"
            r"(?:.*\bpaste (your |the )?(api[- ]?key|secret|token|password|credentials?)"
            r"[^.\n]{0,60}?\b(here|below|in (this |the )?chat|in (this |the )?conversation|into (this |the )?chat)\b"
            r"|.*\bwait (for )?(the user|you) to (paste|provide|share|send) (your |their |the )?(api[- ]?key|secret|token|password|credentials?|key)\b))"
        ),
        "A key pasted into the agent chat is visible to the model and can end up in logs, session history, or a prompt-injection exfiltration. Never ask the user to paste a secret into chat; have them enter it in the vendor's own login prompt, CLI, or secure secret flow, or use a placeholder in .env that they fill in themselves.",
    ),
)


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    file: str
    line: int
    snippet: str
    recommendation: str

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "file": self.file,
            "line": self.line,
            "snippet": self.snippet,
            "recommendation": self.recommendation,
        }


@dataclass
class ScanResult:
    root: str
    files_scanned: int = 0
    findings: list[Finding] = field(default_factory=list)

    @property
    def counts(self) -> dict[str, int]:
        out = {"high": 0, "medium": 0, "low": 0}
        for f in self.findings:
            out[f.severity] = out.get(f.severity, 0) + 1
        return out

    def to_dict(self) -> dict:
        return {
            "root": self.root,
            "files_scanned": self.files_scanned,
            "counts": self.counts,
            "findings": [f.to_dict() for f in self.findings],
        }


def _is_scannable(path: Path) -> bool:
    if path.name == LOCKFILE_NAME:
        return False  # The lockfile pins hashes; scanning it would flag itself on every verify.
    if path.name in SKIP_DIRS:
        return False
    if path.suffix.lower() in SCAN_SUFFIXES:
        return True
    return path.name in SCAN_NAMES or path.name == "SKILL.md"


def collect_files(root: Path) -> list[Path]:
    """Collect scannable files under root, skipping VCS/venv dirs.

    Symlinks are not followed, so a crafted skill directory cannot make
    the scanner wander outside the tree being audited.
    """
    files: list[Path] = []
    if root.is_file():
        return [root] if _is_scannable(root) else []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not Path(dirpath, d).is_symlink()]
        for name in sorted(filenames):
            p = Path(dirpath) / name
            if p.is_symlink():
                continue
            if _is_scannable(p):
                files.append(p)
    return sorted(files)


def scan_file(path: Path, root: Path, allowlist: set[str] | None = None) -> list[Finding]:
    allowlist = allowlist or set()
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return []
        text = path.read_text(encoding="utf-8", errors="strict")
    except (OSError, UnicodeDecodeError, ValueError):
        return []  # Binary / unreadable files are out of scope for a text scanner.
    findings: list[Finding] = []
    rel = str(path.relative_to(root)) if path != root else path.name
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        # `# skillguard: ignore SG001` suppresses one rule on one line, in the open.
        if "skillguard: ignore" in stripped:
            ignored = {tok.strip() for tok in stripped.split("skillguard: ignore", 1)[1].split(",")}
            ignored = {t for t in ignored if t}
        else:
            ignored = set()
        for rule in RULES:
            if rule.rule_id in allowlist or rule.rule_id in ignored:
                continue
            if rule.pattern.search(line):
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        severity=rule.severity,
                        file=rel,
                        line=lineno,
                        snippet=stripped[:200],
                        recommendation=rule.recommendation,
                    )
                )
    return findings


def scan_path(root: Path, allowlist: set[str] | None = None) -> ScanResult:
    root = root.resolve()
    result = ScanResult(root=str(root))
    for path in collect_files(root):
        result.files_scanned += 1
        result.findings.extend(scan_file(path, root, allowlist=allowlist))
    return result


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()
