"""unitlint - lint a systemd unit file.

A unit file is the small INI-like format systemd reads:

    [Unit]
    Description=Web API
    After=network-online.target
    Wants=network-online.target

    [Service]
    Type=simple
    User=webapi
    ExecStart=/usr/bin/web-api --listen 127.0.0.1:8080

    [Install]
    WantedBy=multi-user.target

This module parses that format and runs the UL001-UL009 checks on it.
"""
from __future__ import annotations

import json
import os
import re
import sys
from dataclasses import dataclass, field

VERSION = "1.0.0"
SUBTITLE = "systemd unit file linter"
WIDTH = 100
RIGHT_EDGE = 97
REF_WIDTH = 8

SEVERITY_ORDER = {"CRIT": 0, "WARN": 1}
SEV_CODE = {"CRIT": "31;1", "WARN": "33;1"}
RESULT_CODE = {0: "32;1", 1: "33;1", 2: "31;1"}
EXIT_CODE = {0: "32", 1: "33;1", 2: "31;1"}

SECTION_RE = re.compile(r"^\[([A-Za-z][A-Za-z0-9]*)\]$")
KEY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9]*$")

# Exec* directives that run a command, in the order systemd documents them.
EXEC_KEYS = (
    "ExecCondition",
    "ExecStartPre",
    "ExecStart",
    "ExecStartPost",
    "ExecReload",
    "ExecStop",
    "ExecStopPost",
)

# Prefix characters systemd accepts in front of the command path.
EXEC_PREFIXES = "-@+!:"

# Section name -> the kind of unit it makes the file.
KIND_BY_SECTION = (
    ("Service", "service"),
    ("Socket", "socket"),
    ("Timer", "timer"),
    ("Mount", "mount"),
    ("Automount", "automount"),
    ("Swap", "swap"),
    ("Path", "path"),
    ("Slice", "slice"),
    ("Scope", "scope"),
)

# Directives that belong in one specific section. Used by UL008: a known
# directive in the wrong standard section is silently ignored by systemd.
DIRECTIVE_SECTION: dict[str, str] = {}
for _key in (
    "Description", "Documentation", "After", "Before", "Wants", "Requires", "Requisite",
    "BindsTo", "PartOf", "Conflicts", "OnFailure", "AllowIsolate", "DefaultDependencies",
    "JobTimeoutSec", "ConditionPathExists", "ConditionPathIsDirectory", "ConditionFileNotEmpty",
    "ConditionACPower", "StartLimitIntervalSec", "StartLimitBurst", "FailureAction",
):
    DIRECTIVE_SECTION[_key] = "Unit"
for _key in (
    "Type", "User", "Group", "WorkingDirectory", "RootDirectory", "Restart", "RestartSec",
    "Environment", "EnvironmentFile", "PassEnvironment", "TimeoutStartSec", "TimeoutStopSec",
    "TimeoutSec", "StandardOutput", "StandardError", "SyslogIdentifier", "RemainAfterExit",
    "PIDFile", "KillMode", "KillSignal", "LimitNOFILE", "LimitNPROC", "LimitCORE",
    "OOMScoreAdjust", "Nice", "ProtectSystem", "ProtectHome", "PrivateTmp", "PrivateDevices",
    "NoNewPrivileges", "ProtectKernelTunables", "ProtectKernelModules", "ReadWritePaths",
    "ReadOnlyPaths", "RuntimeDirectory", "StateDirectory", "CacheDirectory", "LogsDirectory",
    "UMask", "AmbientCapabilities", "CapabilityBoundingSet", "Delegate", "TasksMax",
    "MemoryMax", "CPUQuota", "Slice", "NotifyAccess", "WatchdogSec", "SuccessExitStatus",
    *EXEC_KEYS,
):
    DIRECTIVE_SECTION[_key] = "Service"
for _key in ("WantedBy", "RequiredBy", "Alias", "Also", "DefaultInstance"):
    DIRECTIVE_SECTION[_key] = "Install"
STANDARD_SECTIONS = ("Unit", "Service", "Install")


class UnitError(ValueError):
    """Raised when a unit file cannot be parsed."""

    def __init__(self, message: str, line: int = 0) -> None:
        super().__init__(message)
        self.line = line


class UnitReadError(UnitError):
    """Raised when a unit file cannot be opened; the message names the path."""


@dataclass
class Entry:
    section: str
    key: str
    value: str
    line: int


@dataclass
class Unit:
    entries: list[Entry] = field(default_factory=list)
    section_lines: dict[str, int] = field(default_factory=dict)
    section_order: list[str] = field(default_factory=list)
    source: str = "<unit>"

    def has_section(self, name: str) -> bool:
        return name in self.section_lines

    def section_entries(self, name: str) -> list[Entry]:
        return [e for e in self.entries if e.section == name]

    def get_all(self, key: str, section: str | None = None) -> list[Entry]:
        return [e for e in self.entries if e.key == key and (section is None or e.section == section)]

    def last(self, key: str, section: str | None = None) -> Entry | None:
        found = self.get_all(key, section)
        return found[-1] if found else None

    @property
    def kind(self) -> str:
        for name, kind in KIND_BY_SECTION:
            if self.has_section(name):
                return kind
        return "unit"

    @property
    def kind_label(self) -> str:
        return f"{self.kind} unit" if self.kind != "unit" else "unit file"


@dataclass
class Finding:
    id: str
    severity: str
    ref: str
    line: int
    title: str

    @property
    def sort_key(self) -> tuple:
        return (SEVERITY_ORDER[self.severity], self.line, self.id, self.title)


@dataclass
class Report:
    source_file: str
    kind: str
    sections: int
    directives: int
    findings: list[Finding]
    counts: dict[str, int]
    exit_code: int

    @property
    def kind_label(self) -> str:
        return f"{self.kind} unit" if self.kind != "unit" else "unit file"

    def to_dict(self) -> dict:
        return {
            "file": self.source_file,
            "unit_type": self.kind,
            "sections": self.sections,
            "directives": self.directives,
            "summary": {"critical": self.counts["CRIT"], "warnings": self.counts["WARN"]},
            "findings": [
                {"id": f.id, "severity": f.severity, "ref": f.ref, "line": f.line, "title": f.title}
                for f in self.findings
            ],
            "exit_code": self.exit_code,
        }


# --------------------------------------------------------------------------- #
# Parsing
# --------------------------------------------------------------------------- #

def _logical_lines(text: str) -> list[tuple[int, str]]:
    """Collapse backslash continuations and drop comments and blank lines.

    Returns (first line number, logical line) pairs. A comment line inside a
    continuation is skipped, and a comment on its own line is never continued.
    """
    # splitlines() drops the newline that terminates the last line, so a file
    # ending in a backslash really is "continuation at end of file".
    phys = text.splitlines()
    out: list[tuple[int, str]] = []
    i, n = 0, len(phys)
    while i < n:
        raw = phys[i]
        stripped = raw.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith(";"):
            i += 1
            continue
        start = i + 1
        buf = raw.rstrip()
        while buf.endswith("\\"):
            buf = buf[:-1].rstrip()
            i += 1
            while i < n and phys[i].strip().startswith(("#", ";")):
                i += 1
            if i >= n:
                raise UnitError("line continuation at end of file", start)
            buf = buf + " " + phys[i].strip()
        out.append((start, buf))
        i += 1
    return out


def parse_unit(text: str, source: str = "<unit>") -> Unit:
    unit = Unit(source=source)
    current: str | None = None
    for line_no, logical in _logical_lines(text):
        if logical.startswith("["):
            m = SECTION_RE.match(logical)
            if not m:
                raise UnitError(f"malformed section header {logical!r} (expected [Name])", line_no)
            current = m.group(1)
            if current not in unit.section_lines:
                unit.section_lines[current] = line_no
                unit.section_order.append(current)
            continue
        if "=" not in logical:
            raise UnitError(f"expected Key=Value or [Section], got {logical!r}", line_no)
        key, _, value = logical.partition("=")
        key = key.strip()
        if not KEY_RE.match(key):
            raise UnitError(f"invalid directive name {key!r}", line_no)
        if current is None:
            raise UnitError(f"directive {key}= appears before any [Section]", line_no)
        unit.entries.append(Entry(current, key, value.strip(), line_no))
    if not unit.entries:
        raise UnitError("no directives found (expected a systemd unit file starting with [Unit])", 0)
    return unit


def _reason(exc: OSError) -> str:
    text = exc.strerror or str(exc)
    return text[:1].lower() + text[1:]


def load_unit(path: str) -> Unit:
    try:
        with open(path, "r", encoding="utf-8-sig") as fh:
            text = fh.read()
    except OSError as exc:
        raise UnitReadError(f"cannot read {path}: {_reason(exc)}") from exc
    except UnicodeDecodeError as exc:
        raise UnitReadError(f"cannot read {path}: not valid UTF-8") from exc
    return parse_unit(text, source=path)


# --------------------------------------------------------------------------- #
# Command parsing helpers
# --------------------------------------------------------------------------- #

def split_command(value: str) -> tuple[str, str]:
    """Split an Exec*= value into (executable token, rest), dropping prefixes."""
    rest = value.strip()
    while rest and rest[0] in EXEC_PREFIXES:
        rest = rest[1:]
    parts = rest.split(None, 1)
    if not parts:
        return "", ""
    return parts[0], parts[1] if len(parts) > 1 else ""


def shell_operator(value: str) -> str | None:
    """Return the first unquoted shell operator in a command line, if any."""
    in_dq = in_sq = False
    i, n = 0, len(value)
    while i < n:
        ch = value[i]
        if in_sq:
            if ch == "'":
                in_sq = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if in_dq:
            if ch == '"':
                in_dq = False
            i += 1
            continue
        if ch == "'":
            in_sq = True
            i += 1
            continue
        if ch == '"':
            in_dq = True
            i += 1
            continue
        if value[i:i + 2] in ("&&", "||", "$("):
            return value[i:i + 2]
        if ch in "|;><`":
            return ch
        i += 1
    return None


# --------------------------------------------------------------------------- #
# Checks
# --------------------------------------------------------------------------- #

def _exec_entries(unit: Unit) -> list[Entry]:
    """The Exec* commands systemd would actually run.

    An empty assignment (``ExecStart=``) clears every earlier line for that
    key, so ``ExecStart=./old`` followed by ``ExecStart=`` and a new absolute
    ``ExecStart=`` leaves exactly one command.
    """
    lists: dict[str, list[Entry]] = {k: [] for k in EXEC_KEYS}
    for e in unit.section_entries("Service"):
        if e.key in lists:
            if e.value.strip() == "":
                lists[e.key] = []
            else:
                lists[e.key].append(e)
    out: list[Entry] = []
    for key in EXEC_KEYS:
        out.extend(lists[key])
    return out


def lint_unit(unit: Unit, source_file: str | None = None) -> Report:
    findings: list[Finding] = []
    add = lambda id_, sev, ref, line, title: findings.append(Finding(id_, sev, ref, line, title))  # noqa: E731
    is_service = unit.has_section("Service")

    if is_service:
        service_line = unit.section_lines["Service"]
        type_entry = unit.last("Type", "Service")
        unit_type = type_entry.value.lower() if type_entry and type_entry.value else "simple"
        execs = _exec_entries(unit)
        starts = [e for e in execs if e.key == "ExecStart"]

        # UL001 - a non-oneshot service with no ExecStart has nothing to start.
        if unit_type != "oneshot" and not starts:
            add("UL001", "CRIT", "Service", service_line,
                f"no ExecStart= — a Type={unit_type} service has nothing to start")

        # UL002 - systemd refuses Restart=always / on-success on oneshot units.
        restart = unit.last("Restart", "Service")
        if unit_type == "oneshot" and restart and restart.value.lower() in ("always", "on-success"):
            add("UL002", "CRIT", "Service", restart.line,
                f"Type=oneshot with Restart={restart.value.lower()} — systemd refuses to load the unit")

        # UL003 / UL004 - inspect every command line.
        for e in execs:
            token, _ = split_command(e.value)
            if token and not token.startswith(("/", "%")) and "/" in token:
                add("UL003", "CRIT", "Service", e.line,
                    f"{e.key} {token} is relative — systemd requires an absolute path")
            op = shell_operator(e.value)
            if op:
                add("UL004", "WARN", "Service", e.line,
                    f"{e.key} uses shell syntax ({op}) — arguments are passed literally")

        # UL007 - runs as root.
        user = unit.last("User", "Service")
        if user is None or user.value in ("", "root"):
            line = user.line if user is not None else service_line
            title = ("runs as root — set User= to an unprivileged account" if user is not None
                     else "runs as root — no User= directive in [Service]")
            add("UL007", "WARN", "Service", line, title)

        # UL009 - more than one ExecStart on a non-oneshot service.
        if unit_type != "oneshot" and len(starts) > 1:
            add("UL009", "CRIT", "Service", starts[1].line,
                f"{len(starts)} ExecStart= lines for Type={unit_type} — only Type=oneshot may repeat it")

    # UL006 - ordering-only dependency on the network targets.
    pulled = set()
    for e in unit.section_entries("Unit"):
        if e.key in ("Wants", "Requires"):
            pulled.update(e.value.split())
    for e in unit.section_entries("Unit"):
        if e.key != "After":
            continue
        tokens = e.value.split()
        for target in ("network.target", "network-online.target"):
            if target in tokens and target not in pulled:
                add("UL006", "WARN", "Unit", e.line,
                    f"After={target} without Wants= — ordering only, not pulled in")

    # UL005 - nothing to enable with.
    install = unit.section_entries("Install")
    hooks = [e for e in install if e.key in ("WantedBy", "RequiredBy") and e.value.strip()]
    if not unit.has_section("Install"):
        add("UL005", "WARN", "Install", 0, "no [Install] section — the unit cannot be enabled")
    elif not hooks:
        add("UL005", "WARN", "Install", unit.section_lines["Install"],
            "no WantedBy= or RequiredBy= — systemctl enable has nothing to hook onto")

    # UL008 - known directive in the wrong standard section.
    for e in unit.entries:
        if e.section not in STANDARD_SECTIONS:
            continue
        expected = DIRECTIVE_SECTION.get(e.key)
        if expected is not None and expected != e.section:
            add("UL008", "WARN", e.section, e.line,
                f"{e.key}= is ignored in [{e.section}] — it belongs in [{expected}]")

    findings.sort(key=lambda f: f.sort_key)
    counts = {s: sum(1 for f in findings if f.severity == s) for s in ("CRIT", "WARN")}
    exit_code = 2 if counts["CRIT"] else (1 if counts["WARN"] else 0)
    return Report(
        source_file=source_file or unit.source,
        kind=unit.kind,
        sections=len(unit.section_order),
        directives=len(unit.entries),
        findings=findings,
        counts=counts,
        exit_code=exit_code,
    )


# --------------------------------------------------------------------------- #
# Rendering
# --------------------------------------------------------------------------- #

def colors_enabled(force: bool | None = None) -> bool:
    if force is True:
        return True
    if force is False:
        return False
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    return sys.stdout.isatty()


class Painter:
    def __init__(self, on: bool) -> None:
        self.on = on

    def __call__(self, code: str, text: str) -> str:
        return f"\x1b[{code}m{text}\x1b[0m" if self.on else text


def trunc(text: str, n: int) -> str:
    return text if len(text) <= n else text[: n - 1] + "…"


def wrap_hanging(text: str, first_budget: int, cont_budget: int, indent: int) -> list[str]:
    lines: list[str] = []
    current = ""

    def budget() -> int:
        return max(8, first_budget) if not lines else max(8, cont_budget)

    for word in text.split():
        while len(word) > budget():
            if current:
                lines.append(current)
                current = ""
            b = budget()
            lines.append(word[:b])
            word = word[b:]
        if not current:
            current = word
        elif len(current) + 1 + len(word) <= budget():
            current += " " + word
        else:
            lines.append(current)
            current = word
    if current:
        lines.append(current)
    if not lines:
        return [""]
    return [lines[0]] + [" " * indent + ln for ln in lines[1:]]


def plural(n: int, word: str, many: str | None = None) -> str:
    return f"{n} {word}" if n == 1 else f"{n} {many or word + 's'}"


def _section(p: Painter, title: str, meta: str) -> str:
    left = f"   {title}"
    pad = max(1, RIGHT_EDGE - len(left) - len(meta))
    return p("1", left) + " " * pad + p("2", meta)


def _verdict(rep: Report) -> str:
    c, w = rep.counts["CRIT"], rep.counts["WARN"]
    if rep.exit_code == 2:
        return f"{c} critical · {plural(w, 'warning')} — fix the ExecStart lines before the next reload"
    if rep.exit_code == 1:
        return f"{plural(w, 'warning')} · 0 critical — review these directives when convenient"
    return "unit file is clean — absolute paths, least privilege and a proper [Install]"


def _no_findings(rep: Report) -> str:
    if rep.kind == "service":
        return "No findings: one absolute ExecStart, an unprivileged user and an [Install] target."
    return "No findings: every directive is in the right section and the install target is present."


def render(rep: Report, color: bool | None = None) -> str:
    p = Painter(colors_enabled(color))
    c = rep.counts
    out: list[str] = []
    rule = p("90", " " + "─" * WIDTH)

    title_left = f" unitlint {VERSION}  "
    right = rep.kind_label
    pad = max(1, WIDTH + 1 - len(title_left + SUBTITLE) - len(right))
    out.append(p("1;36", title_left) + p("2", SUBTITLE) + " " * pad + p("90", right))
    out.append(rule)

    # file line: long paths are shortened from the left so the name stays visible
    tail = f" · {plural(rep.sections, 'section')} · {plural(rep.directives, 'directive')} · {rep.kind_label}"
    budget = max(12, WIDTH + 1 - 13 - len(tail))
    name = rep.source_file if len(rep.source_file) <= budget else "…" + rep.source_file[-(budget - 1):]
    out.append(f" {p('2', 'file'.ljust(12))}{p('1', name)}{tail}")
    out.append(
        f" {p('2', 'checks'.ljust(12))}"
        "UL001–UL009 · ExecStart · oneshot restarts · paths · shell syntax · install · root"
    )
    crit_txt = f"{c['CRIT']} critical"
    warn_txt = plural(c["WARN"], "warning")
    out.append(
        f" {p('2', 'result'.ljust(12))}{p(SEV_CODE['CRIT'], crit_txt)} · {p(SEV_CODE['WARN'], warn_txt)}"
    )
    out.append(rule)

    meta = f"{c['CRIT']} critical · {plural(c['WARN'], 'warning')}"
    out.append(_section(p, "FINDINGS", meta))
    if not rep.findings:
        out.append(" " + p("32", _no_findings(rep)))

    prefix = "   " + " " * 5 + " " + " " * 5 + " " + " " * REF_WIDTH + " "
    content = RIGHT_EDGE - len(prefix)
    for f in rep.findings:
        head = (
            f"   {p(SEV_CODE[f.severity], f.severity.ljust(5))} {f.id:<5} "
            f"{p('2', trunc(f.ref, REF_WIDTH).ljust(REF_WIDTH))} "
        )
        chunks = wrap_hanging(f.title, content, content, len(prefix))
        out.append(head + chunks[0])
        out.extend(chunks[1:])
    out.append(rule)

    verdict = _verdict(rep)
    out.append(
        f" {p('2', 'verdict'.ljust(12))}{p(RESULT_CODE[rep.exit_code], verdict)} · "
        f"{p(EXIT_CODE[rep.exit_code], f'exit {rep.exit_code}')}"
    )
    return "\n".join(out) + "\n"


def as_json(rep: Report) -> str:
    return json.dumps({"tool": "unitlint", "version": VERSION, **rep.to_dict()}, indent=2, ensure_ascii=False) + "\n"
