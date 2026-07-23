#!/usr/bin/env python3
"""
CI/CD Sentinel -- GitHub Actions vulnerability scanner + self-verifying patcher
=================================================================================
Single-file build: everything (parser, taint tracking, rules, patch generator,
HTML report) lives in this one script so it's easy to copy-paste and run.

Usage:
    python3 cicd_sentinel.py --demo
    python3 cicd_sentinel.py --path /path/to/repo_or_yml_folder
    python3 cicd_sentinel.py --path ./workflow.yml --json out.json --html out.html

Requires: PyYAML  (pip install pyyaml)
"""

import argparse
import difflib
import glob
import html
import json
import os
import re
import sys
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

import yaml

# =============================================================================
# 1. MODEL -- parse a workflow YAML into a structured model with line numbers
# =============================================================================

class LineLoader(yaml.SafeLoader):
    """YAML SafeLoader that stamps every mapping with its starting line
    number, so every finding/patch can point at an exact source line."""


def _construct_mapping(loader: "LineLoader", node: yaml.MappingNode) -> dict:
    mapping = yaml.SafeLoader.construct_mapping(loader, node, deep=True)
    mapping["__line__"] = node.start_mark.line + 1  # 1-indexed
    return mapping


LineLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping
)


@dataclass
class Step:
    index: int
    job_name: str
    name: str
    raw: dict
    line: int

    @property
    def run(self) -> Optional[str]:
        return self.raw.get("run")

    @property
    def uses(self) -> Optional[str]:
        return self.raw.get("uses")

    @property
    def env(self) -> dict:
        return self.raw.get("env") or {}

    @property
    def with_(self) -> dict:
        return self.raw.get("with") or {}

    @property
    def continue_on_error(self) -> bool:
        return bool(self.raw.get("continue-on-error"))


@dataclass
class Job:
    name: str
    raw: dict
    line: int
    steps: list = field(default_factory=list)

    @property
    def runs_on(self) -> Any:
        return self.raw.get("runs-on")

    @property
    def permissions(self) -> Any:
        return self.raw.get("permissions")


@dataclass
class Workflow:
    path: str
    text: str
    lines: list
    raw: dict
    jobs: list = field(default_factory=list)

    @property
    def on(self) -> Any:
        return self.raw.get("on") or self.raw.get(True)  # PyYAML quirk: bare 'on:' -> True

    @property
    def permissions(self) -> Any:
        return self.raw.get("permissions")

    def triggers(self) -> set:
        on = self.on
        if isinstance(on, str):
            return {on}
        if isinstance(on, list):
            return set(on)
        if isinstance(on, dict):
            return set(on.keys())
        return set()


def parse_workflow_text(path: str, text: str) -> Workflow:
    raw = yaml.load(text, Loader=LineLoader) or {}
    wf = Workflow(path=path, text=text, lines=text.splitlines(), raw=raw)
    jobs_dict = raw.get("jobs") or {}
    for job_name, job_raw in jobs_dict.items():
        if not isinstance(job_raw, dict):
            continue
        job = Job(name=job_name, raw=job_raw, line=job_raw.get("__line__", 0))
        for i, step_raw in enumerate(job_raw.get("steps") or []):
            if not isinstance(step_raw, dict):
                continue
            step = Step(
                index=i, job_name=job_name,
                name=step_raw.get("name", f"step[{i}]"),
                raw=step_raw, line=step_raw.get("__line__", 0),
            )
            job.steps.append(step)
        wf.jobs.append(job)
    return wf


def parse_workflow(path: str) -> Workflow:
    with open(path, "r", encoding="utf-8") as f:
        text = f.read()
    return parse_workflow_text(path, text)


# =============================================================================
# 2. TAINT -- untrusted GitHub Actions expression sources
# =============================================================================

EXPR_RE = re.compile(r"\$\{\{\s*(.*?)\s*\}\}")

# Documented untrusted / attacker-controlled context fields.
# Source: GitHub's own "Security hardening for GitHub Actions" guidance.
UNTRUSTED_PATTERNS = [
    r"github\.event\.issue\.title",
    r"github\.event\.issue\.body",
    r"github\.event\.pull_request\.title",
    r"github\.event\.pull_request\.body",
    r"github\.event\.pull_request\.head\.ref",
    r"github\.event\.pull_request\.head\.label",
    r"github\.event\.comment\.body",
    r"github\.event\.review\.body",
    r"github\.event\.review_comment\.body",
    r"github\.event\.discussion\.title",
    r"github\.event\.discussion\.body",
    r"github\.event\.pages\[.*?\]\.page_name",
    r"github\.event\.commits\[.*?\]\.message",
    r"github\.event\.head_commit\.message",
    r"github\.event\.head_commit\.author\.(name|email)",
    r"github\.event\.workflow_run\.head_branch",
    r"github\.head_ref",
]
UNTRUSTED_RE = re.compile("|".join(f"(?:{p})" for p in UNTRUSTED_PATTERNS))


def extract_expressions(text: str) -> list:
    if not text or not isinstance(text, str):
        return []
    return EXPR_RE.findall(text)


def untrusted_expressions(text: str) -> list:
    return [e for e in extract_expressions(text) if UNTRUSTED_RE.search(e)]


def is_sha_pinned(ref: str) -> bool:
    return bool(re.fullmatch(r"[0-9a-fA-F]{40}", ref or ""))


# =============================================================================
# 3. RULES -- the 9-rule detection engine
# =============================================================================

SECURITY_KEYWORDS = ("scan", "audit", "lint", "test", "security", "sast", "codeql")


@dataclass
class Finding:
    rule_id: str
    severity: str          # CRITICAL / HIGH / MEDIUM / LOW
    title: str
    cwe: str
    job: str
    line: int
    confidence: int        # 0-100
    description: str
    evidence: str = ""
    auto_fixable: bool = True
    extra: dict = field(default_factory=dict)


SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def rule_script_injection(wf) -> list:
    """CICD-001: untrusted expression interpolated into a shell run: step."""
    out = []
    for job in wf.jobs:
        for step in job.steps:
            if not step.run:
                continue
            bad = untrusted_expressions(step.run)
            if bad:
                out.append(Finding(
                    rule_id="CICD-001", severity="CRITICAL",
                    title="Script injection via untrusted expression in run step",
                    cwe="CWE-94", job=job.name, line=step.line, confidence=95,
                    description=(
                        f"Step interpolates untrusted expression(s) {bad} directly "
                        f"into a shell command. An attacker who controls that value "
                        f"(e.g. a PR title) can inject arbitrary shell syntax that "
                        f"executes on the runner."
                    ),
                    evidence=step.run.strip(),
                    extra={"expressions": bad, "step_name": step.name},
                ))
    return out


def rule_unpinned_action(wf) -> list:
    """CICD-002: third-party action pinned to a mutable ref, not a SHA."""
    out = []
    for job in wf.jobs:
        for step in job.steps:
            uses = step.uses
            if not uses or "@" not in uses:
                continue
            action, ref = uses.rsplit("@", 1)
            if action.startswith("./") or is_sha_pinned(ref):
                continue
            severity = "HIGH" if ref in ("main", "master", "latest") else "MEDIUM"
            out.append(Finding(
                rule_id="CICD-002", severity=severity,
                title="Third-party action not pinned to a commit SHA",
                cwe="CWE-829", job=job.name, line=step.line, confidence=90,
                description=(
                    f"'{uses}' is pinned to the mutable ref '{ref}'. If the action "
                    f"owner's repo or tag is compromised, the new code runs in your "
                    f"pipeline with your secrets on the next run, with no diff to "
                    f"review. Pin to a full-length commit SHA instead."
                ),
                evidence=f"uses: {uses}",
                extra={"action": action, "ref": ref},
            ))
    return out


def rule_pull_request_target_checkout(wf) -> list:
    """CICD-003: pull_request_target checking out the PR author's own head."""
    out = []
    if "pull_request_target" not in wf.triggers():
        return out
    for job in wf.jobs:
        checkout_step = None
        risky_ref = False
        for step in job.steps:
            if step.uses and step.uses.split("@")[0] == "actions/checkout":
                checkout_step = step
                ref = str(step.with_.get("ref", ""))
                if "pull_request.head" in ref or "github.head_ref" in ref:
                    risky_ref = True
        if checkout_step and risky_ref:
            out.append(Finding(
                rule_id="CICD-003", severity="CRITICAL",
                title="pull_request_target checks out untrusted PR head",
                cwe="CWE-284", job=job.name, line=checkout_step.line, confidence=92,
                description=(
                    "This workflow runs on 'pull_request_target', which grants "
                    "write-scoped secrets and a token with repo permissions -- but "
                    "then checks out the PR author's own (untrusted) commit. Any "
                    "code in that PR (build scripts, tests, actions) now executes "
                    "with your privileged token. This is the classic 'pwn request' "
                    "pattern used to steal secrets from public repos."
                ),
                evidence=f"ref: {checkout_step.with_.get('ref')}",
                auto_fixable=False,
                extra={"step_name": checkout_step.name},
            ))
    return out


def rule_permissions(wf) -> list:
    """CICD-004: missing / overly broad permissions block."""
    out = []
    risky_triggers = {"pull_request_target", "issue_comment", "workflow_run"}
    top_perms = wf.permissions
    if top_perms == "write-all":
        out.append(Finding(
            rule_id="CICD-004", severity="HIGH",
            title="GITHUB_TOKEN granted write-all permissions",
            cwe="CWE-269", job="(workflow)", line=wf.raw.get("__line__", 1), confidence=88,
            description=(
                "permissions: write-all grants the automatic GITHUB_TOKEN full "
                "read/write across every scope for this run. Least privilege says "
                "each workflow should declare only the scopes it actually needs."
            ),
            evidence="permissions: write-all",
        ))
    elif top_perms is None and wf.triggers() & risky_triggers:
        out.append(Finding(
            rule_id="CICD-004", severity="MEDIUM",
            title="No explicit permissions block on a risky trigger",
            cwe="CWE-269", job="(workflow)", line=wf.raw.get("__line__", 1), confidence=70,
            description=(
                f"Workflow responds to {sorted(wf.triggers() & risky_triggers)} but "
                f"declares no top-level 'permissions:' block, so GITHUB_TOKEN falls "
                f"back to the repository/organization default (often broader than "
                f"this workflow needs)."
            ),
            evidence="(no permissions key present)",
        ))
    return out


def rule_secrets_on_risky_trigger(wf) -> list:
    """CICD-005: secrets used on a fork-triggerable event without an origin guard."""
    out = []
    risky = {"pull_request_target", "workflow_run"}
    if not (wf.triggers() & risky):
        return out
    for job in wf.jobs:
        job_if = str(job.raw.get("if", ""))
        guarded = "head.repo.full_name" in job_if or "repository_owner" in job_if
        for step in job.steps:
            haystack = " ".join(str(v) for v in [step.run, step.with_, step.env] if v)
            if "secrets." in haystack and not guarded:
                step_if = str(step.raw.get("if", ""))
                if "head.repo.full_name" in step_if or "repository_owner" in step_if:
                    continue
                out.append(Finding(
                    rule_id="CICD-005", severity="HIGH",
                    title="Secret used on a fork-triggerable event without an origin guard",
                    cwe="CWE-200", job=job.name, line=step.line, confidence=75,
                    description=(
                        "This step references a secret while the workflow can be "
                        "triggered by forked-repo activity, with no 'if:' condition "
                        "restricting execution to the base repository. A malicious "
                        "fork PR can trigger this job and exfiltrate the secret."
                    ),
                    evidence=(step.run or str(step.with_))[:200],
                    auto_fixable=False,
                    extra={"step_name": step.name},
                ))
    return out


def rule_continue_on_error_security(wf) -> list:
    """CICD-006: continue-on-error silencing a security-relevant step."""
    out = []
    for job in wf.jobs:
        for step in job.steps:
            if not step.continue_on_error:
                continue
            haystack = f"{step.name} {step.run or ''}".lower()
            if any(k in haystack for k in SECURITY_KEYWORDS):
                out.append(Finding(
                    rule_id="CICD-006", severity="MEDIUM",
                    title="continue-on-error silences a security-relevant step",
                    cwe="CWE-390", job=job.name, line=step.line, confidence=65,
                    description=(
                        f"Step '{step.name}' looks security-relevant but sets "
                        f"continue-on-error: true, so a failing scan/audit/test "
                        f"won't fail the pipeline -- vulnerabilities can merge "
                        f"silently."
                    ),
                    evidence="continue-on-error: true",
                    extra={"step_name": step.name},
                ))
    return out


def rule_curl_pipe_shell(wf) -> list:
    """CICD-007: curl|bash / wget|sh unverified remote code execution."""
    out = []
    for job in wf.jobs:
        for step in job.steps:
            if not step.run:
                continue
            run = step.run
            if ("curl" in run or "wget" in run) and "|" in run and (
                "sh" in run.split("|")[-1] or "bash" in run.split("|")[-1]
            ):
                out.append(Finding(
                    rule_id="CICD-007", severity="MEDIUM",
                    title="Remote script piped directly into a shell",
                    cwe="CWE-494", job=job.name, line=step.line, confidence=80,
                    description=(
                        "Downloading a script and piping it straight into "
                        "bash/sh executes unverified remote code with no integrity "
                        "check. If the remote host or CDN is compromised or the "
                        "connection is tampered with, the runner executes attacker "
                        "code."
                    ),
                    evidence=run.strip(),
                    extra={"step_name": step.name},
                ))
    return out


def rule_cache_key_taint(wf) -> list:
    """CICD-008: cache key built from untrusted input (cache poisoning)."""
    out = []
    for job in wf.jobs:
        for step in job.steps:
            if not step.uses or not step.uses.split("@")[0].endswith("actions/cache"):
                continue
            key = str(step.with_.get("key", ""))
            bad = untrusted_expressions(key)
            if bad:
                out.append(Finding(
                    rule_id="CICD-008", severity="MEDIUM",
                    title="Cache key derived from untrusted input",
                    cwe="CWE-345", job=job.name, line=step.line, confidence=70,
                    description=(
                        f"Cache key includes untrusted expression(s) {bad}. An "
                        f"attacker who controls that value can choose a cache key "
                        f"that collides with a future trusted build, poisoning the "
                        f"cache with malicious artifacts."
                    ),
                    evidence=f"key: {key}",
                    auto_fixable=False,
                    extra={"expressions": bad, "step_name": step.name},
                ))
    return out


def rule_self_hosted_on_pr(wf) -> list:
    """CICD-009: self-hosted runner reachable from a public pull_request event."""
    out = []
    if "pull_request" not in wf.triggers():
        return out
    for job in wf.jobs:
        runs_on = job.runs_on
        labels = runs_on if isinstance(runs_on, list) else [runs_on]
        if any("self-hosted" in str(l) for l in labels):
            out.append(Finding(
                rule_id="CICD-009", severity="HIGH",
                title="Self-hosted runner reachable from public pull_request event",
                cwe="CWE-668", job=job.name, line=job.line, confidence=72,
                description=(
                    "This job runs on a self-hosted runner and triggers on "
                    "pull_request. Anyone who can open a PR can run arbitrary "
                    "workflow code on your self-hosted infrastructure, which "
                    "typically persists state between runs and may sit inside "
                    "your internal network."
                ),
                evidence=f"runs-on: {runs_on}",
                auto_fixable=False,
            ))
    return out


ALL_RULES = [
    rule_script_injection, rule_unpinned_action, rule_pull_request_target_checkout,
    rule_permissions, rule_secrets_on_risky_trigger, rule_continue_on_error_security,
    rule_curl_pipe_shell, rule_cache_key_taint, rule_self_hosted_on_pr,
]

_RULE_BY_ID = {
    "CICD-001": rule_script_injection, "CICD-002": rule_unpinned_action,
    "CICD-003": rule_pull_request_target_checkout, "CICD-004": rule_permissions,
    "CICD-005": rule_secrets_on_risky_trigger, "CICD-006": rule_continue_on_error_security,
    "CICD-007": rule_curl_pipe_shell, "CICD-008": rule_cache_key_taint,
    "CICD-009": rule_self_hosted_on_pr,
}


def scan_workflow(wf) -> list:
    findings = []
    for rule in ALL_RULES:
        findings.extend(rule(wf))
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.line))
    return findings


# =============================================================================
# 4. PATCHER -- deterministic template patches + self-verification
# =============================================================================

def _indent_of(line: str) -> str:
    return line[: len(line) - len(line.lstrip(" "))]


def patch_script_injection(wf, finding) -> str:
    """CICD-001: move each tainted expression into an env var."""
    lines = list(wf.lines)
    line_idx = finding.line - 1
    run_line_idx = None
    for i in range(line_idx, min(line_idx + 6, len(lines))):
        if re.search(r"^\s*run:\s*", lines[i]):
            run_line_idx = i
            break
    if run_line_idx is None:
        return wf.text

    run_line = lines[run_line_idx]
    indent = _indent_of(run_line)
    m = re.match(r"^(\s*run:\s*)(.*)$", run_line)
    prefix, rest = m.group(1), m.group(2)
    quote = '"' if rest.startswith('"') else ("'" if rest.startswith("'") else "")
    body = rest[1:-1] if quote and rest.endswith(quote) else rest

    exprs = finding.extra.get("expressions", [])
    env_lines = []
    new_body = body
    for n, expr in enumerate(exprs):
        var = f"UNTRUSTED_INPUT_{n}"
        new_body = new_body.replace("${{ " + expr + " }}", f"${var}").replace(
            "${{" + expr + "}}", f"${var}"
        )
        env_lines.append(f"{indent}  {var}: ${{{{ {expr} }}}}")

    new_run_line = f"{prefix}{quote}{new_body}{quote}"
    new_block = [new_run_line, f"{indent}env:"] + env_lines
    new_lines = lines[:run_line_idx] + new_block + lines[run_line_idx + 1:]
    return "\n".join(new_lines) + ("\n" if wf.text.endswith("\n") else "")


def _resolve_sha(action: str, ref: str):
    """Resolve an action ref to a full commit SHA via the GitHub REST API.
    Unauthenticated calls are rate-limited to 60/hour; set GITHUB_TOKEN to
    raise that limit."""
    try:
        import urllib.request
        url = f"https://api.github.com/repos/{action}/commits/{ref}"
        headers = {"User-Agent": "cicd-sentinel", "Accept": "application/vnd.github+json"}
        token = os.environ.get("GITHUB_TOKEN")
        if token:
            headers["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=4) as resp:
            data = json.loads(resp.read())
            return data.get("sha")
    except Exception:
        return None


def patch_unpinned_action(wf, finding) -> str:
    """CICD-002: pin 'uses: owner/repo@ref' to a resolved commit SHA."""
    lines = list(wf.lines)
    line_idx = finding.line - 1
    uses_line_idx = None
    for i in range(line_idx, min(line_idx + 4, len(lines))):
        if re.search(r"^\s*-?\s*uses:\s*", lines[i]):
            uses_line_idx = i
            break
    if uses_line_idx is None:
        return wf.text

    action = finding.extra["action"]
    ref = finding.extra["ref"]
    sha = _resolve_sha(action, ref)
    line = lines[uses_line_idx]
    indent = _indent_of(line)

    if sha:
        new_line = re.sub(re.escape(f"{action}@{ref}"), f"{action}@{sha}  # pinned from {ref}", line)
    else:
        new_line = (
            line + f"\n{indent}# TODO(sentinel): could not resolve '{ref}' to a SHA "
                   f"automatically -- pin manually, e.g. via `gh api repos/{action}/commits/{ref} --jq .sha`"
        )
    lines[uses_line_idx] = new_line
    return "\n".join(lines) + ("\n" if wf.text.endswith("\n") else "")


def patch_permissions(wf, finding) -> str:
    """CICD-004: inject a least-privilege permissions block after 'on:'."""
    lines = list(wf.lines)
    insert_at = 1
    for i, l in enumerate(lines):
        if re.match(r"^on:\s*", l) or re.match(r"^on\s*:\s*$", l):
            depth_indent = None
            j = i + 1
            while j < len(lines):
                if lines[j].strip() == "":
                    j += 1
                    continue
                cur_indent = len(lines[j]) - len(lines[j].lstrip(" "))
                if depth_indent is None:
                    depth_indent = cur_indent
                if depth_indent and cur_indent < depth_indent:
                    break
                if cur_indent == 0 and lines[j].strip() and not lines[j].startswith(" "):
                    break
                j += 1
            insert_at = j
            break
    block = ["permissions:", "  contents: read"]
    new_lines = lines[:insert_at] + block + lines[insert_at:]
    return "\n".join(new_lines) + ("\n" if wf.text.endswith("\n") else "")


def patch_continue_on_error(wf, finding) -> str:
    """CICD-006: drop the continue-on-error line so failures propagate."""
    lines = list(wf.lines)
    for i in range(max(0, finding.line - 1), min(finding.line + 6, len(lines))):
        if "continue-on-error" in lines[i]:
            del lines[i]
            break
    return "\n".join(lines) + ("\n" if wf.text.endswith("\n") else "")


def patch_curl_pipe_shell(wf, finding) -> str:
    """CICD-007: annotate with a checksum-verification TODO."""
    lines = list(wf.lines)
    for i in range(max(0, finding.line - 1), min(finding.line + 4, len(lines))):
        if "run:" in lines[i]:
            indent = _indent_of(lines[i])
            lines.insert(i, f"{indent}# TODO(sentinel): download to a file and verify its "
                            f"checksum/signature before executing, instead of piping directly into a shell")
            break
    return "\n".join(lines) + ("\n" if wf.text.endswith("\n") else "")


PATCHERS = {
    "CICD-001": patch_script_injection,
    "CICD-002": patch_unpinned_action,
    "CICD-004": patch_permissions,
    "CICD-006": patch_continue_on_error,
    "CICD-007": patch_curl_pipe_shell,
}


def generate_patch(wf, finding):
    """Returns (patched_text, unified_diff, verified: bool|None)."""
    fn = PATCHERS.get(finding.rule_id)
    if not fn:
        return None, None, None
    try:
        patched_text = fn(wf, finding)
    except Exception:
        return None, None, None

    diff = "\n".join(difflib.unified_diff(
        wf.text.splitlines(), patched_text.splitlines(),
        fromfile=f"a/{wf.path}", tofile=f"b/{wf.path}", lineterm=""
    ))
    verified = _verify_patch(finding, patched_text)
    return patched_text, diff, verified


def _verify_patch(finding, patched_text) -> Optional[bool]:
    """Re-parse the patched YAML and re-run the originating rule. Only
    marked verified if that specific rule no longer fires for this job --
    a real regression check, not an assertion."""
    rule_fn = _RULE_BY_ID.get(finding.rule_id)
    if not rule_fn:
        return None
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".yml", delete=False, encoding="utf-8") as tmp:
            tmp.write(patched_text)
            tmp_path = tmp.name
        patched_wf = parse_workflow(tmp_path)
        os.unlink(tmp_path)
    except Exception:
        return None
    remaining = rule_fn(patched_wf)
    still_present = any(f.job == finding.job for f in remaining)
    return not still_present


# =============================================================================
# 5. REPORT -- self-contained HTML report with a source->sink "taint trace"
# =============================================================================

CSS = """
:root {
  --ink:#0A1220; --panel:#101B2E; --line:#24334F; --text:#E9EFFB; --text-dim:#90A2C4;
  --signal:#3FD6C3; --signal-dim:#23594F; --crit:#FF5A67; --high:#FFA94D; --med:#7C93E8; --low:#8CA0C4;
}
* { box-sizing: border-box; }
html { scroll-behavior: smooth; }
body {
  margin: 0; background: var(--ink);
  background-image: radial-gradient(circle at 15% 0%, rgba(63,214,195,0.08), transparent 45%),
                     radial-gradient(circle at 85% 20%, rgba(255,90,103,0.06), transparent 40%);
  color: var(--text); font-family: "IBM Plex Sans","Segoe UI",-apple-system,sans-serif; line-height: 1.5;
}
.wrap { max-width: 980px; margin: 0 auto; padding: 0 24px 96px; }
header.ledger { padding: 56px 0 36px; border-bottom: 1px solid var(--line); }
.eyebrow { font-family:"IBM Plex Mono",monospace; font-size:12px; letter-spacing:.18em; text-transform:uppercase; color:var(--signal); margin:0 0 14px; }
h1.title { font-size: clamp(30px,4.4vw,46px); font-weight:650; letter-spacing:-.01em; margin:0 0 8px; }
.subtitle { color:var(--text-dim); font-size:15.5px; margin:0 0 32px; max-width:640px; }
.case-strip { display:flex; gap:1px; background:var(--line); border:1px solid var(--line); border-radius:10px; overflow:hidden; }
.case-cell { flex:1; background:var(--panel); padding:18px 20px; }
.case-cell .n { font-family:"IBM Plex Mono",monospace; font-size:28px; font-weight:600; }
.case-cell .l { font-size:11px; letter-spacing:.1em; text-transform:uppercase; color:var(--text-dim); margin-top:4px; }
.case-cell.crit .n { color:var(--crit); } .case-cell.high .n { color:var(--high); }
.case-cell.med .n { color:var(--med); } .case-cell.ver .n { color:var(--signal); }
.target-line { margin-top:20px; font-family:"IBM Plex Mono",monospace; font-size:12.5px; color:var(--text-dim); }
.target-line b { color:var(--text); font-weight:500; }
.file-heading { margin:52px 0 18px; display:flex; align-items:baseline; gap:10px; }
.file-heading .path { font-family:"IBM Plex Mono",monospace; font-size:17px; font-weight:600; }
.file-heading .count { color:var(--text-dim); font-size:13px; }
.card { background:var(--panel); border:1px solid var(--line); border-left:3px solid var(--sev-color,var(--med)); border-radius:10px; padding:22px 24px 20px; margin-bottom:18px; }
.card-top { display:flex; align-items:center; gap:10px; flex-wrap:wrap; margin-bottom:10px; }
.badge { font-family:"IBM Plex Mono",monospace; font-size:10.5px; font-weight:700; letter-spacing:.08em; padding:3px 9px; border-radius:5px; text-transform:uppercase; }
.badge.CRITICAL { background:rgba(255,90,103,.15); color:var(--crit); border:1px solid rgba(255,90,103,.35); }
.badge.HIGH { background:rgba(255,169,77,.15); color:var(--high); border:1px solid rgba(255,169,77,.35); }
.badge.MEDIUM { background:rgba(124,147,232,.15); color:var(--med); border:1px solid rgba(124,147,232,.35); }
.rule-id { font-family:"IBM Plex Mono",monospace; font-size:11.5px; color:var(--text-dim); }
.cwe { font-family:"IBM Plex Mono",monospace; font-size:11px; color:var(--text-dim); margin-left:auto; }
.finding-title { font-size:17px; font-weight:600; margin:2px 0 4px; }
.meta { font-size:12px; color:var(--text-dim); font-family:"IBM Plex Mono",monospace; margin-bottom:14px; }
.desc { font-size:14px; color:#C9D4EA; margin-bottom:16px; max-width:760px; }
.trace { display:flex; align-items:center; gap:0; margin:16px 0; overflow-x:auto; }
.trace-node { font-family:"IBM Plex Mono",monospace; font-size:11.5px; padding:8px 12px; border-radius:7px; white-space:nowrap; flex-shrink:0; }
.trace-node.source { background:rgba(255,90,103,.12); border:1px dashed var(--crit); color:#FFC2C7; }
.trace-node.sink { background:rgba(63,214,195,.10); border:1px solid var(--signal); color:var(--signal); }
.trace-node .lbl { display:block; font-size:9px; letter-spacing:.08em; text-transform:uppercase; opacity:.7; margin-bottom:2px; }
.trace-arrow { flex:0 0 46px; height:2px; background:repeating-linear-gradient(90deg,var(--signal-dim) 0 6px,transparent 6px 10px); position:relative; margin:0 4px; }
.trace-arrow::after { content:""; position:absolute; right:-1px; top:50%; width:6px; height:6px; border-right:2px solid var(--signal); border-bottom:2px solid var(--signal); transform:translateY(-50%) rotate(-45deg); }
.evidence { background:var(--ink); border:1px solid var(--line); border-radius:8px; padding:12px 14px; font-family:"IBM Plex Mono",monospace; font-size:12.5px; color:#D6DEEF; overflow-x:auto; white-space:pre; margin-bottom:4px; }
.diff { margin-top:14px; }
.diff summary { cursor:pointer; font-size:12.5px; color:var(--text-dim); font-family:"IBM Plex Mono",monospace; padding:6px 0; }
.diff summary:hover { color:var(--text); }
.diff pre { background:var(--ink); border:1px solid var(--line); border-radius:8px; padding:14px; font-family:"IBM Plex Mono",monospace; font-size:12px; overflow-x:auto; margin-top:8px; }
.diff .add { color:#6EE7B7; } .diff .del { color:#FF8B93; } .diff .ctx { color:var(--text-dim); }
.stamp { display:inline-flex; align-items:center; gap:6px; font-family:"IBM Plex Mono",monospace; font-size:10.5px; font-weight:700; letter-spacing:.08em; text-transform:uppercase; padding:4px 10px; border-radius:5px; transform:rotate(-2deg); margin-top:12px; }
.stamp.verified { border:1.5px solid var(--signal); color:var(--signal); }
.stamp.manual { border:1.5px solid var(--high); color:var(--high); }
.stamp.unverified { border:1.5px solid var(--text-dim); color:var(--text-dim); }
footer { margin-top:60px; padding-top:24px; border-top:1px solid var(--line); color:var(--text-dim); font-size:12px; font-family:"IBM Plex Mono",monospace; }
@media (prefers-reduced-motion: reduce) { * { scroll-behavior:auto !important; } }
"""

SEV_COLOR_VAR = {"CRITICAL": "var(--crit)", "HIGH": "var(--high)", "MEDIUM": "var(--med)", "LOW": "var(--low)"}


def _esc(s) -> str:
    return html.escape(str(s), quote=True)


def _diff_html(diff_text: str) -> str:
    out = []
    for line in diff_text.splitlines():
        cls = "ctx"
        if line.startswith("+") and not line.startswith("+++"):
            cls = "add"
        elif line.startswith("-") and not line.startswith("---"):
            cls = "del"
        out.append(f'<span class="{cls}">{_esc(line)}</span>')
    return "\n".join(out)


def _trace_html(f) -> str:
    exprs = f.extra.get("expressions")
    sink_label = None
    if f.rule_id == "CICD-001":
        sink_label = "shell run: step"
    elif f.rule_id == "CICD-008":
        sink_label = "cache key"
    elif f.rule_id == "CICD-003":
        exprs = [f.evidence.replace("ref: ", "")]
        sink_label = "checked out with privileged token"
    if not exprs or not sink_label:
        return ""
    return f"""
    <div class="trace">
      <div class="trace-node source"><span class="lbl">untrusted source</span>{_esc(exprs[0])}</div>
      <div class="trace-arrow"></div>
      <div class="trace-node sink"><span class="lbl">sink</span>{_esc(sink_label)}</div>
    </div>"""


def _finding_html(f, patch=None) -> str:
    diff_block = ""
    stamp = ""
    if f.auto_fixable and patch and patch[0]:
        _, diff, verified = patch
        diff_block = f"""
        <details class="diff">
          <summary>View suggested patch (unified diff)</summary>
          <pre>{_diff_html(diff)}</pre>
        </details>"""
        if verified is True:
            stamp = '<div class="stamp verified">&#10003; verified fix</div>'
        elif verified is False:
            stamp = '<div class="stamp unverified">patch generated, re-scan still flags it</div>'
    elif not f.auto_fixable:
        stamp = '<div class="stamp manual">manual remediation required</div>'

    return f"""
    <div class="card" style="--sev-color:{SEV_COLOR_VAR.get(f.severity,'var(--med)')}">
      <div class="card-top">
        <span class="badge {f.severity}">{f.severity}</span>
        <span class="rule-id">{f.rule_id}</span>
        <span class="cwe">{f.cwe}</span>
      </div>
      <div class="finding-title">{_esc(f.title)}</div>
      <div class="meta">job: {_esc(f.job)} &middot; line {f.line} &middot; confidence {f.confidence}%</div>
      <div class="desc">{_esc(f.description)}</div>
      {_trace_html(f)}
      <div class="evidence">{_esc(f.evidence)}</div>
      {diff_block}
      {stamp}
    </div>"""


def render_report(results, out_path: str, scanned_target: str):
    total = sum(len(r["findings"]) for r in results)
    crit = sum(1 for r in results for f in r["findings"] if f.severity == "CRITICAL")
    high = sum(1 for r in results for f in r["findings"] if f.severity == "HIGH")
    med = sum(1 for r in results for f in r["findings"] if f.severity == "MEDIUM")
    verified_count = sum(
        1 for r in results for i, f in enumerate(r["findings"])
        if r["patches"].get(i) and r["patches"][i][2] is True
    )

    file_sections = []
    for r in results:
        wf = r["workflow"]
        findings = r["findings"]
        if not findings:
            continue
        cards = "".join(_finding_html(f, r["patches"].get(i)) for i, f in enumerate(findings))
        file_sections.append(f"""
        <div class="file-heading">
          <span class="path">{_esc(wf.path)}</span>
          <span class="count">{len(findings)} finding{'s' if len(findings) != 1 else ''}</span>
        </div>
        {cards}""")

    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    html_doc = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>CI/CD Sentinel &mdash; Audit Report</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:wght@400;500;600;650;700&family=IBM+Plex+Mono:wght@400;500;600;700&display=swap" rel="stylesheet">
<style>{CSS}</style>
</head>
<body>
<div class="wrap">
  <header class="ledger">
    <p class="eyebrow">CI/CD Sentinel &mdash; taint-tracking workflow auditor</p>
    <h1 class="title">Pipeline Security Audit</h1>
    <p class="subtitle">Static analysis of GitHub Actions workflows: source-to-sink taint tracking for untrusted event data, supply-chain pinning checks, and self-verifying patch generation.</p>
    <div class="case-strip">
      <div class="case-cell"><div class="n">{total}</div><div class="l">Findings</div></div>
      <div class="case-cell crit"><div class="n">{crit}</div><div class="l">Critical</div></div>
      <div class="case-cell high"><div class="n">{high}</div><div class="l">High</div></div>
      <div class="case-cell med"><div class="n">{med}</div><div class="l">Medium</div></div>
      <div class="case-cell ver"><div class="n">{verified_count}</div><div class="l">Verified fixes</div></div>
    </div>
    <p class="target-line">target: <b>{_esc(scanned_target)}</b> &nbsp;&middot;&nbsp; generated {now} &nbsp;&middot;&nbsp; rules: 9</p>
  </header>

  {"".join(file_sections) if file_sections else '<p style="margin-top:40px;color:var(--text-dim)">No findings. Nice pipeline.</p>'}

  <footer>
    CI/CD Sentinel &mdash; rules cross-referenced to CWE. Detection is static analysis with confidence scores, not a formal proof; treat CRITICAL/HIGH findings as priority review items, not certainties.
  </footer>
</div>
</body>
</html>"""
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(html_doc)
    return out_path


# =============================================================================
# 6. DEMO WORKFLOWS -- embedded so --demo works with zero extra files
# =============================================================================

DEMO_WORKFLOWS = {
    "demo/build_pr.yml": """name: Build PR

on:
  pull_request:
    branches: [main]

jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@main

      - name: Greet contributor
        run: echo "Thanks for the PR titled ${{ github.event.pull_request.title }}"

      - name: Install extra tool
        run: curl -sSL https://example.com/install.sh | bash

      - name: Build
        run: npm ci && npm run build

      - name: Security scan
        continue-on-error: true
        run: npm audit --audit-level=high

      - name: Cache deps
        uses: actions/cache@v3
        with:
          path: ~/.npm
          key: npm-${{ github.event.pull_request.head.ref }}
""",
    "demo/label_pr.yml": """name: Label and Comment on PR

on:
  pull_request_target:
    types: [opened, synchronize]

permissions: write-all

jobs:
  comment:
    runs-on: self-hosted
    steps:
      - name: Checkout PR head
        uses: actions/checkout@v3
        with:
          ref: ${{ github.event.pull_request.head.sha }}

      - name: Install deps and run build script from PR
        run: |
          npm ci
          npm run build

      - name: Post deployment status
        run: |
          curl -X POST https://api.example.com/deploy \\
            -H "Authorization: Bearer ${{ secrets.DEPLOY_TOKEN }}" \\
            -d "pr=${{ github.event.pull_request.number }}"
""",
}


# =============================================================================
# 7. CLI
# =============================================================================

SEV_ICON = {"CRITICAL": "[CRIT]", "HIGH": "[HIGH]", "MEDIUM": "[MED] ", "LOW": "[LOW] "}


def find_workflow_files(path: str) -> list:
    if os.path.isfile(path) and path.endswith((".yml", ".yaml")):
        return [path]
    if os.path.isdir(path):
        candidates = glob.glob(os.path.join(path, ".github", "workflows", "*.yml"))
        candidates += glob.glob(os.path.join(path, ".github", "workflows", "*.yaml"))
        if not candidates:
            candidates = glob.glob(os.path.join(path, "*.yml"))
            candidates += glob.glob(os.path.join(path, "*.yaml"))
        return sorted(candidates)
    return []


def scan_workflows(workflows: list):
    """workflows: list of Workflow objects already parsed."""
    results = []
    for wf in workflows:
        findings = scan_workflow(wf)
        patches = {}
        for i, f in enumerate(findings):
            if f.auto_fixable:
                patches[i] = generate_patch(wf, f)
        results.append({"workflow": wf, "findings": findings, "patches": patches})
    return results


def load_demo_workflows() -> list:
    return [parse_workflow_text(path, text) for path, text in DEMO_WORKFLOWS.items()]


def load_path_workflows(path: str) -> list:
    files = find_workflow_files(path)
    workflows = []
    for fp in files:
        try:
            workflows.append(parse_workflow(fp))
        except Exception as e:
            print(f"  ! failed to parse {fp}: {e}", file=sys.stderr)
    return workflows


def print_summary(results, target):
    total = sum(len(r["findings"]) for r in results)
    print()
    print("=" * 64)
    print("  CI/CD Sentinel -- GitHub Actions vulnerability scanner")
    print("=" * 64)
    print(f"  target: {target}")
    print(f"  files scanned: {len(results)}   findings: {total}")
    print("-" * 64)
    for r in results:
        wf = r["workflow"]
        if not r["findings"]:
            continue
        print(f"\n  {wf.path}")
        for i, f in enumerate(r["findings"]):
            icon = SEV_ICON.get(f.severity, "      ")
            verified = ""
            if f.auto_fixable and r["patches"].get(i):
                v = r["patches"][i][2]
                verified = "  (verified fix available)" if v else ""
            print(f"    {icon} {f.rule_id}  {f.title}  [line {f.line}]{verified}")
    print()
    print("=" * 64)


def results_to_json(results, target):
    out = {"target": target, "files": []}
    for r in results:
        wf = r["workflow"]
        findings_out = []
        for i, f in enumerate(r["findings"]):
            patch = r["patches"].get(i)
            findings_out.append({
                "rule_id": f.rule_id, "severity": f.severity, "title": f.title,
                "cwe": f.cwe, "job": f.job, "line": f.line, "confidence": f.confidence,
                "description": f.description, "evidence": f.evidence,
                "auto_fixable": f.auto_fixable,
                "patch_diff": patch[1] if patch else None,
                "patch_verified": patch[2] if patch else None,
            })
        out["files"].append({"path": wf.path, "findings": findings_out})
    return out


def main():
    ap = argparse.ArgumentParser(description="CI/CD Sentinel -- GitHub Actions vulnerability scanner")
    ap.add_argument("--path", help="Path to a repo folder, a folder of .yml files, or a single workflow file")
    ap.add_argument("--demo", action="store_true", help="Scan the two built-in demo vulnerable workflows")
    ap.add_argument("--json", default="reports/report.json", help="Where to write the JSON report")
    ap.add_argument("--html", default="reports/report.html", help="Where to write the HTML report")
    args = ap.parse_args()

    if args.demo or not args.path:
        target = "(built-in demo workflows)"
        workflows = load_demo_workflows()
    else:
        target = args.path
        if not os.path.exists(target):
            print(f"Path not found: {target}")
            sys.exit(1)
        workflows = load_path_workflows(target)

    if not workflows:
        print(f"No workflow .yml/.yaml files found for target: {target}")
        sys.exit(1)

    results = scan_workflows(workflows)
    print_summary(results, target)

    os.makedirs(os.path.dirname(args.json) or ".", exist_ok=True)
    os.makedirs(os.path.dirname(args.html) or ".", exist_ok=True)
    with open(args.json, "w", encoding="utf-8") as f:
        json.dump(results_to_json(results, target), f, indent=2)
    render_report(results, args.html, target)

    print(f"JSON report : {args.json}")
    print(f"HTML report : {args.html}")


if __name__ == "__main__":
    main()