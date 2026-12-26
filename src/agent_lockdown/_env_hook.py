"""Ultra-low-latency runtime handler for the global .env PreToolUse hook.

Intentionally keeps top-level imports minimal (stdlib ``sys`` only) so
``asa --run-env-hook`` / ``asa-env-hook`` executes in a few milliseconds
without loading audit layers, ``urllib``, ``argparse``, or ``dataclasses``.
"""

from __future__ import annotations

import sys

HOOK_MARKER = "asa-env-guard"
RUN_HOOK_FLAG = "--run-env-hook"

SAFE_ENV_SUFFIXES = (
    ".example", ".sample", ".template", ".dist",
    ".defaults", ".schema", ".md", ".txt", ".rst",
)

CODE_ENV_IDENTIFIERS = frozenset({
    "process.env", "meta.env", "import.meta.env", "deno.env",
    "bun.env", "cypress.env", "window.env", "global.env",
    "globalthis.env", "os.env", "sys.env", "ctx.env", "self.env",
})

PATH_ARG_KEYS = (
    "file_path", "path", "filePath", "Path", "target_file", "TargetFile",
    "uri", "file", "filename", "source", "destination", "glob", "pattern",
    "include", "directory_path", "TargetDirectory",
)

MULTI_PATH_ARG_KEYS = ("paths", "files", "patterns", "targets", "includePatterns")

COMMAND_ARG_KEYS = ("command", "CommandLine", "cmd", "script", "code")

_SENSITIVE_ENV_PREFIXES = (
    "secrets.", "secret.", "prod.", "production.", "local.", "dev.",
    "staging.", "credentials.", "auth.", "app.", "docker.",
)

# Lazily compiled regexes (only loaded when an input actually mentions "env").
_REGEXES = None


def _get_regexes():
    global _REGEXES
    if _REGEXES is None:
        import re

        env_token_re = re.compile(
            r"""(?:^|[\s'"`(=:<|,])((?:[A-Za-z0-9_./~*-]*/)?(?:\.env(?:\.[A-Za-z0-9_.*-]+|\*)?|[A-Za-z0-9_.-]+\.env))(?=$|[\s'"`);>|,&])""",
            re.I,
        )
        safe_git_cmd_re = re.compile(
            r"^\s*(?:git\s+(?:-[A-Za-z]\s+\S+\s+)*(?:check-ignore|rm\s+--cached|status|add\s+\.gitignore|commit|log)\b|gh\s+(?:repo|pr|issue|release)\b|(?:asa|agent-lockdown|agent-security-audit)\b)",
            re.I,
        )
        safe_gitignore_echo_re = re.compile(
            r"""^\s*(?:echo|printf)\s+['"]?\.env(?:\.\*|\*)?['"]?\s*>>\s*(?:\S+/)?\.gitignore\s*$""",
            re.I,
        )
        seg_split_re = re.compile(r"(?:&&|\|\||[|;&\n])")
        _REGEXES = (env_token_re, safe_git_cmd_re, safe_gitignore_echo_re, seg_split_re)
    return _REGEXES


def is_sensitive_env_path(raw_path: str, *, from_command: bool = False) -> bool:
    """True when raw_path points to a sensitive .env file rather than a safe template."""
    if not raw_path or not isinstance(raw_path, str):
        return False
    cleaned = raw_path.strip().strip("'\"`();,|&<>")
    if not cleaned:
        return False
    low_full = cleaned.replace("\\", "/").lower()
    if "env" not in low_full:
        return False
    if from_command and low_full in CODE_ENV_IDENTIFIERS:
        return False
    trimmed = low_full.rstrip("/")
    idx = trimmed.rfind("/")
    base = trimmed[idx + 1:] if idx >= 0 else trimmed
    if not base:
        return False
    if any(base.endswith(ext) for ext in SAFE_ENV_SUFFIXES):
        return False
    if base in (".env", ".env*", "*.env", ".env.*"):
        return True
    if base.startswith(".env."):
        return True
    if base.endswith(".env"):
        if from_command and "/" not in low_full and not base.startswith(_SENSITIVE_ENV_PREFIXES):
            return False
        return True
    return False


def is_sensitive_env_command(cmd: str) -> str | None:
    """Return the matched sensitive .env token if a shell/code command accesses a .env file."""
    if not cmd or not isinstance(cmd, str):
        return None
    if "env" not in cmd.lower():
        return None
    env_token_re, safe_git_cmd_re, safe_gitignore_echo_re, seg_split_re = _get_regexes()
    for seg in seg_split_re.split(cmd):
        seg_str = seg.strip()
        if not seg_str:
            continue
        has_subshell = "$(" in seg_str or "`" in seg_str
        if not has_subshell and (
            safe_git_cmd_re.match(seg_str) or safe_gitignore_echo_re.match(seg_str)
        ):
            continue
        for m in env_token_re.finditer(seg_str):
            token = m.group(1)
            if is_sensitive_env_path(token, from_command=True):
                return token
    return None


def check_tool_call(tool_name: str, tool_input) -> str | None:
    """Inspect a tool call's name and arguments. Return a human-readable match reason or None."""
    if isinstance(tool_input, str):
        if "env" not in tool_input.lower() and "\\u" not in tool_input.lower():
            return None
        import json

        try:
            tool_input = json.loads(tool_input)
        except Exception:  # noqa: BLE001
            if is_sensitive_env_path(tool_input):
                return tool_input
            return is_sensitive_env_command(tool_input)

    if not isinstance(tool_input, dict):
        return None

    for key in PATH_ARG_KEYS:
        val = tool_input.get(key)
        if isinstance(val, str) and is_sensitive_env_path(val):
            return "%s (%s=%s)" % (tool_name or "tool", key, val)

    for key in MULTI_PATH_ARG_KEYS:
        vals = tool_input.get(key)
        if isinstance(vals, (list, tuple)):
            for val in vals:
                if isinstance(val, str) and is_sensitive_env_path(val):
                    return "%s (%s=%s)" % (tool_name or "tool", key, val)
                if isinstance(val, dict):
                    hit = check_tool_call(tool_name, val)
                    if hit:
                        return hit

    for val in tool_input.values():
        if isinstance(val, (list, tuple)):
            for item in val:
                if isinstance(item, dict):
                    hit = check_tool_call(tool_name, item)
                    if hit:
                        return hit

    for key in COMMAND_ARG_KEYS:
        val = tool_input.get(key)
        if isinstance(val, str):
            hit = is_sensitive_env_command(val)
            if hit:
                return "%s (%s references %s)" % (tool_name or "shell", key, hit)

    for nested_key in ("args", "input", "tool_input", "parameters"):
        nested = tool_input.get(nested_key)
        if isinstance(nested, dict) and nested is not tool_input:
            hit = check_tool_call(tool_name, nested)
            if hit:
                return hit

    return None


def run_env_hook(stdin_text: str, mode: str = "deny") -> tuple[int, str, str]:
    """Process a hook payload from stdin. Returns (exit_code, stdout, stderr).

    Fails open (exit 0) on malformed input so a hook error never bricks an agent session.
    """
    raw = (stdin_text or "").strip()
    if not raw:
        return 0, "", ""

    # Ultra-fast allow path (>99% of all tool calls):
    # Every sensitive rule requires the ASCII substring "env" (case-insensitive).
    # JSON unicode escapes (\uXXXX) bypass the fast path so they are decoded by json.loads.
    low = raw.lower()
    if "env" not in low and "\\u" not in low:
        has_agy = '"hookEventName"' in raw or '"toolCall"' in raw
        has_cursor = (
            '"cursor_version"' in raw
            or '"beforeReadFile"' in raw
            or '"beforeShellExecution"' in raw
            or '"beforeMCPExecution"' in raw
        )
        if not has_agy and not has_cursor:
            # Claude Code, Codex, Hermes, Grok, Copilot, Factory, Qwen, Kiro all return
            # (0, "", "") for both valid allow payloads and malformed inputs.
            return 0, "", ""

        import json

        try:
            payload = json.loads(raw)
        except Exception:  # noqa: BLE001
            return 0, "", ""
        if not isinstance(payload, dict):
            return 0, "", ""
        if "hookEventName" in payload or "toolCall" in payload:
            if payload.get("hookEventName") == "PreToolUse":
                return 0, '{"decision": "allow"}', ""
            return 0, "{}", ""
        event_name = str(payload.get("hook_event_name") or "")
        if "cursor_version" in payload or event_name in (
            "beforeReadFile",
            "beforeShellExecution",
            "beforeMCPExecution",
        ):
            return 0, '{"permission": "allow"}', ""
        return 0, "", ""

    import json

    try:
        payload = json.loads(raw)
    except Exception:  # noqa: BLE001
        return 0, "", ""
    if not isinstance(payload, dict):
        return 0, "", ""

    # 1. Antigravity / Gemini CLI protocol (camelCase hookEventName / toolCall)
    if "hookEventName" in payload or "toolCall" in payload:
        tc = payload.get("toolCall") if isinstance(payload.get("toolCall"), dict) else {}
        tool_name = str(tc.get("name") or payload.get("toolName") or "")
        tool_args = tc.get("args") if isinstance(tc.get("args"), dict) else payload
        hit = check_tool_call(tool_name, tool_args)
        if hit:
            decision = "ask" if mode == "ask" else "deny"
            reason = (
                "agent-lockdown (%s): blocked access to secret .env file via %s. "
                "Use .env.example for templates." % (HOOK_MARKER, hit)
            )
            return 0, json.dumps({"decision": decision, "reason": reason}), ""
        if payload.get("hookEventName") == "PreToolUse":
            return 0, '{"decision": "allow"}', ""
        return 0, "{}", ""

    # 2. Cursor hook protocol (beforeReadFile / beforeShellExecution)
    event_name = str(payload.get("hook_event_name") or "")
    if "cursor_version" in payload or event_name in (
        "beforeReadFile",
        "beforeShellExecution",
        "beforeMCPExecution",
    ):
        tool_name = event_name or str(payload.get("tool_name") or "cursor")
        tool_args = payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else payload
        hit = check_tool_call(tool_name, tool_args)
        if hit:
            reason = (
                "agent-lockdown (%s): blocked access to secret .env file via %s." % (HOOK_MARKER, hit)
            )
            if mode == "ask":
                return 0, json.dumps({"permission": "ask", "user_message": reason, "agent_message": reason}), ""
            return 2, json.dumps({"permission": "deny", "user_message": reason, "agent_message": reason}), reason
        return 0, '{"permission": "allow"}', ""

    # 3. Hermes shell hook protocol (pre_tool_call)
    if event_name == "pre_tool_call":
        tool_name = str(payload.get("tool_name") or "")
        tool_args = payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else (payload.get("args") or {})
        hit = check_tool_call(tool_name, tool_args)
        if hit:
            reason = (
                "agent-lockdown (%s): blocked access to secret .env file via %s." % (HOOK_MARKER, hit)
            )
            if mode == "ask":
                return 0, json.dumps({"action": "approve", "message": reason, "rule_key": "asa_env_guard"}), ""
            return 2, json.dumps({"action": "block", "message": reason}), reason
        return 0, "", ""

    # 4. Claude Code / Codex CLI / Grok CLI / Copilot / Factory / Qwen / Kiro (PreToolUse / preToolUse)
    tool_name = str(payload.get("tool_name") or payload.get("toolName") or event_name or "")
    tool_args = (
        payload.get("tool_input")
        if isinstance(payload.get("tool_input"), dict)
        else payload.get("toolInput")
        if isinstance(payload.get("toolInput"), dict)
        else payload.get("args")
        if isinstance(payload.get("args"), dict)
        else payload.get("input")
        if isinstance(payload.get("input"), dict)
        else payload
    )
    hit = check_tool_call(tool_name, tool_args)
    if hit:
        reason = (
            "agent-lockdown (%s): blocked access to secret .env file via %s. "
            "Use .env.example for templates." % (HOOK_MARKER, hit)
        )
        if mode == "ask":
            out = {
                "hookSpecificOutput": {
                    "hookEventName": event_name or "PreToolUse",
                    "permissionDecision": "ask",
                    "permissionDecisionReason": reason,
                }
            }
            return 0, json.dumps(out), ""
        return 2, "", reason

    return 0, "", ""


def parse_fast_hook_mode(argv: list[str]) -> str | None:
    """Parse ``--run-env-hook [--hook-mode deny|ask]`` without importing argparse.

    Returns ``"deny"`` or ``"ask"`` when argv is a pure hook invocation, or ``None``
    to fall back to the full argparse CLI (e.g. ``--help`` or unknown flags).
    """
    if RUN_HOOK_FLAG not in argv:
        return None
    mode = "deny"
    i = 0
    n = len(argv)
    while i < n:
        tok = argv[i]
        if tok == RUN_HOOK_FLAG:
            i += 1
        elif tok == "--hook-mode":
            if i + 1 >= n or argv[i + 1] not in ("deny", "ask"):
                return None
            mode = argv[i + 1]
            i += 2
        elif tok.startswith("--hook-mode="):
            val = tok.split("=", 1)[1]
            if val not in ("deny", "ask"):
                return None
            mode = val
            i += 1
        else:
            return None
    return mode


def cli_main(argv: list[str] | None = None) -> int:
    """Dedicated ultra-fast entrypoint for ``asa-env-hook``."""
    args = sys.argv[1:] if argv is None else list(argv)
    mode = "deny"
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == RUN_HOOK_FLAG:
            i += 1
        elif tok == "--hook-mode" and i + 1 < len(args) and args[i + 1] in ("deny", "ask"):
            mode = args[i + 1]
            i += 2
        elif tok.startswith("--hook-mode=") and tok.split("=", 1)[1] in ("deny", "ask"):
            mode = tok.split("=", 1)[1]
            i += 1
        else:
            from .cli import main as full_main

            return full_main([RUN_HOOK_FLAG] + args)
    stdin_text = sys.stdin.read() if not sys.stdin.isatty() else ""
    rc, out, err = run_env_hook(stdin_text, mode=mode)
    if out:
        sys.stdout.write(out + "\n")
    if err:
        sys.stderr.write(err + "\n")
    return rc
