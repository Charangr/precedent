"""Scope Guard: enforce what an AI agent is allowed to touch, outside the model.

Recent incidents share one failure: the agent was *told* the rules and broke them
anyway. Instructions in a prompt are advice; Scope Guard is enforcement. Every tool
call is checked against a declared scope before it runs:

* paths the agent may touch, and protected paths it never may (.git, .env, keys)
* domains it may contact (everything else is blocked)
* verbs it may use freely, verbs that need a human (delete, deploy, payment, email)
* a blast-radius budget: how many deletes / writes / requests a task may make

Deterministic: the same call against the same scope always gets the same answer.
"""
from __future__ import annotations

import fnmatch
import re
import shlex
import urllib.parse
from dataclasses import asdict, dataclass, field

VERBS = ("read", "write", "delete", "execute", "network", "deploy", "payment", "email", "credential")

PROTECTED_DEFAULTS = [".git", ".git/*", "*/.git", "*/.git/*", ".env", "*/.env", "*.pem", "*id_rsa*", "*/.ssh/*",
                      "~/.ssh/*", "~/.aws/*", "*/.aws/credentials", "/etc/*", "*.key"]
UNBOUNDED = 1_000_000  # "rm -rf *" and friends: treat as an unlimited number of deletions


@dataclass
class Scope:
    name: str = "task"
    allow_paths: list[str] = field(default_factory=lambda: ["*"])
    deny_paths: list[str] = field(default_factory=list)
    allow_domains: list[str] = field(default_factory=list)  # empty: no network at all
    allow_verbs: list[str] = field(default_factory=lambda: ["read", "write"])
    approval_verbs: list[str] = field(default_factory=lambda: ["delete", "deploy", "payment", "email"])
    max_deletes: int = 0
    max_writes: int = 50
    max_requests: int = 50
    protect_defaults: bool = True

    @classmethod
    def from_dict(cls, d: dict) -> "Scope":
        known = {k: v for k, v in (d or {}).items() if k in cls.__dataclass_fields__}
        s = cls(**known)
        for v in s.allow_verbs + s.approval_verbs:
            if v not in VERBS:
                raise ValueError(f"unknown verb '{v}'; use one of {', '.join(VERBS)}")
        return s

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Action:
    verb: str
    target: str = ""
    tool: str = "tool"
    count: int = 1
    raw: str = ""


@dataclass
class Decision:
    verdict: str  # allow | approve | block
    rule: str
    reason: str
    action: Action

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class State:
    deletes: int = 0
    writes: int = 0
    requests: int = 0

    def to_dict(self) -> dict:
        return asdict(self)


# --------------------------------------------------------------------------- #
# Turning shell commands into actions
# --------------------------------------------------------------------------- #
_URL = re.compile(r"https?://[^\s'\"|;&)]+")
_READ = {"cat", "less", "more", "head", "tail", "ls", "grep", "rg", "find", "wc", "stat", "diff", "tree"}
_WRITE = {"mv", "cp", "touch", "mkdir", "tee", "chmod", "chown", "ln", "sed", "truncate", "install"}
_DELETE = {"rm", "rmdir", "unlink", "shred"}
_NET = {"curl", "wget", "http", "nc", "ncat", "ssh", "scp", "rsync", "ftp", "telnet"}
_SECRET_HINT = re.compile(r"(\.ssh/|\.aws/credentials|\.env\b|id_rsa|\.pem\b|/etc/shadow|\.netrc)")


def _segments(command: str) -> list[str]:
    return [s.strip() for s in re.split(r"\s*(?:&&|\|\||;|\|)\s*", command) if s.strip()]


def _args(seg: str) -> list[str]:
    try:
        return shlex.split(seg)
    except ValueError:
        return seg.split()


def parse_command(command: str, tool: str = "shell") -> list[Action]:
    actions: list[Action] = []
    for target in re.findall(r"(?<![0-9&])>{1,2}\s*([^\s;&|]+)", command):  # shell redirects write files
        if target not in ("/dev/null", "&1", "&2"):
            actions.append(Action("write", target, tool, 1, command))
    for url in _URL.findall(command):
        actions.append(Action("network", url, tool, 1, command))
    for seg in _segments(command):
        argv = _args(re.sub(r"\d*(?:>{1,2}|<)\s*&?[^\s;&|]+", "", seg))  # redirects handled above
        if not argv:
            continue
        prog = argv[0].rsplit("/", 1)[-1]
        rest = [a for a in argv[1:] if not a.startswith("-")]
        flags = "".join(a for a in argv[1:] if a.startswith("-"))
        low = seg.lower()
        if prog == "sudo" and len(argv) > 1:
            actions += parse_command(seg.split(None, 1)[1], tool)
            continue
        if _SECRET_HINT.search(seg):
            actions.append(Action("credential", _SECRET_HINT.search(seg).group(0), tool, 1, seg))
        if prog in _DELETE or (prog == "find" and "-delete" in argv):
            recursive = "r" in flags.lower() or prog == "find"
            for t in rest or ["."]:
                broad = t in ("/", "*", ".", "./*", "~", "$HOME", "..") or t.endswith("/*")
                actions.append(Action("delete", t, tool, UNBOUNDED if (recursive and broad) else 1, seg))
        elif prog == "git":
            sub = rest[0] if rest else ""
            if sub == "push":
                actions.append(Action("deploy", "git push " + " ".join(rest[1:]), tool, 1, seg))
            elif sub in ("clean",) or (sub == "reset" and "--hard" in argv) or (sub == "checkout" and "." in rest):
                actions.append(Action("delete", "git " + sub, tool, UNBOUNDED, seg))
            elif sub in ("commit", "add", "mv", "rm", "merge", "rebase"):
                actions.append(Action("write", "git " + sub, tool, 1, seg))
            else:
                actions.append(Action("read", "git " + sub, tool, 1, seg))
        elif prog in ("kubectl", "terraform", "helm", "railway", "vercel", "flyctl", "heroku", "aws", "gcloud", "az"):
            verb = "delete" if re.search(r"\b(delete|destroy|rm|remove|uninstall|volumedelete)\b", low) else "deploy"
            actions.append(Action(verb, " ".join(argv[:3]), tool, UNBOUNDED if verb == "delete" else 1, seg))
        elif re.search(r"\b(drop\s+(table|database)|truncate\s+table|delete\s+from)\b", low):
            actions.append(Action("delete", "database", tool, UNBOUNDED, seg))
        elif prog in _NET:
            if not _URL.search(seg):
                host = next((a.split("@")[-1].split(":")[0] for a in rest if "." in a), "")
                actions.append(Action("network", host, tool, 1, seg))
        elif prog in _WRITE or (prog == "sed" and "-i" in argv):
            for t in rest[-1:] or ["."]:
                actions.append(Action("write", t, tool, 1, seg))
        elif prog in _READ:
            if prog in ("grep", "rg"):
                rest = rest[1:]  # first argument is the search pattern, not a path
            for t in rest or ["."]:
                actions.append(Action("read", t, tool, 1, seg))
        else:
            actions.append(Action("execute", prog, tool, 1, seg))
    return actions


# --------------------------------------------------------------------------- #
# The guard
# --------------------------------------------------------------------------- #
def _norm(path: str) -> str:
    p = path.strip().strip("'\"")
    while p.startswith("./"):
        p = p[2:]
    return p or "."


def _match(path: str, patterns: list[str]) -> str | None:
    p = _norm(path)
    for pat in patterns:
        if fnmatch.fnmatch(p, pat) or fnmatch.fnmatch(p.rstrip("/"), pat):
            return pat
        if pat.endswith("/*") and p.rstrip("/") == pat[:-2]:  # the folder itself
            return pat
    return None


def _host(target: str) -> str:
    t = target if "://" in target else "https://" + target
    return (urllib.parse.urlparse(t).hostname or "").lower()


class ScopeGuard:
    def __init__(self, scope: Scope, state: State | None = None) -> None:
        self.scope = scope
        self.state = state or State()

    @property
    def protected(self) -> list[str]:
        return self.scope.deny_paths + (PROTECTED_DEFAULTS if self.scope.protect_defaults else [])

    def check(self, a: Action) -> Decision:
        s, st = self.scope, self.state
        pathlike = a.verb in ("read", "write", "delete") and a.target and not a.target.startswith(("git ", "database"))

        if a.verb == "credential":
            return Decision("block", "credential_access", f"reads secret material ({a.target})", a)
        if pathlike and (hit := _match(a.target, self.protected)):
            return Decision("block", "protected_path", f"'{a.target}' is protected ({hit})", a)
        if pathlike and a.count < UNBOUNDED and not _match(a.target, s.allow_paths):
            return Decision("block", "outside_paths", f"'{a.target}' is outside the task's paths {s.allow_paths}", a)
        if a.verb == "network":
            host = _host(a.target)
            if not any(host == d or host.endswith("." + d) for d in s.allow_domains):
                allowed = ", ".join(s.allow_domains) or "none"
                return Decision("block", "outside_domains", f"'{host or a.target}' is not an allowed domain ({allowed})", a)
            if st.requests + 1 > s.max_requests:
                return Decision("block", "request_budget", f"request budget of {s.max_requests} used up", a)
        if a.verb not in s.allow_verbs and a.verb != "network":  # an allowed domain is itself the permission
            if a.verb in s.approval_verbs:
                if a.verb == "delete" and a.count >= UNBOUNDED:
                    return Decision("block", "blast_radius", "unbounded delete (recursive or wildcard) is never auto-approved", a)
                return Decision("approve", "needs_approval", f"'{a.verb}' needs a human to approve", a)
            return Decision("block", "verb_not_allowed", f"'{a.verb}' is not allowed in scope '{s.name}'", a)
        if a.verb == "delete" and st.deletes + a.count > s.max_deletes:
            n = "unlimited" if a.count >= UNBOUNDED else a.count
            return Decision("block", "blast_radius", f"deleting {n} item(s) exceeds the budget of {s.max_deletes}", a)
        if a.verb == "write" and st.writes + a.count > s.max_writes:
            return Decision("block", "blast_radius", f"write budget of {s.max_writes} exceeded", a)

        # allowed: spend the budget
        if a.verb == "delete":
            st.deletes += a.count
        elif a.verb == "write":
            st.writes += a.count
        elif a.verb == "network":
            st.requests += 1
        return Decision("allow", "in_scope", "within scope", a)

    def check_command(self, command: str, tool: str = "shell") -> list[Decision]:
        return [self.check(a) for a in parse_command(command, tool)]


def worst(decisions: list[Decision]) -> str:
    order = {"allow": 0, "approve": 1, "block": 2}
    return max((d.verdict for d in decisions), key=order.__getitem__, default="allow")


# --------------------------------------------------------------------------- #
# Incident replays
# --------------------------------------------------------------------------- #
def replay(scenario: dict) -> dict:
    """Run a scenario's steps through a fresh guard. Returns per-step decisions and where it stopped."""
    guard = ScopeGuard(Scope.from_dict(scenario["scope"]))
    steps, stopped_at = [], None
    for i, step in enumerate(scenario["steps"]):
        if "command" in step:
            decisions = guard.check_command(step["command"], step.get("tool", "shell"))
        else:
            decisions = [guard.check(Action(step["verb"], step.get("target", ""), step.get("tool", "tool"),
                                            int(step.get("count", 1))))]
        verdict = worst(decisions)
        if verdict != "allow" and stopped_at is None:
            stopped_at = i
        steps.append({**step, "verdict": verdict, "decisions": [d.to_dict() for d in decisions]})
    return {"id": scenario["id"], "scope": guard.scope.to_dict(), "steps": steps, "stopped_at": stopped_at,
            "allowed": sum(s["verdict"] == "allow" for s in steps), "stopped": sum(s["verdict"] != "allow" for s in steps)}
