"""Tests for unitlint."""
from __future__ import annotations

import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import unitlint  # noqa: E402
import unitlint_core as core  # noqa: E402
from unitlint_core import (  # noqa: E402
    VERSION,
    Finding,
    Painter,
    Report,
    Unit,
    UnitError,
    as_json,
    colors_enabled,
    lint_unit,
    load_unit,
    parse_unit,
    plural,
    render,
    shell_operator,
    split_command,
    trunc,
    wrap_hanging,
)

FIXTURE = ROOT / "fixtures" / "web-api.service"
ANSI = "\x1b["
RULE = " " + "─" * 100

CLEAN = (
    "[Unit]\n"
    "Description=Web API\n"
    "After=network-online.target\n"
    "Wants=network-online.target\n"
    "\n"
    "[Service]\n"
    "Type=simple\n"
    "User=webapi\n"
    "Group=webapi\n"
    "ExecStart=/usr/bin/web-api --listen 127.0.0.1:8080\n"
    "Restart=on-failure\n"
    "RestartSec=2\n"
    "\n"
    "[Install]\n"
    "WantedBy=multi-user.target\n"
)

WARN_ONLY = (
    "[Unit]\n"
    "Description=Backup timer\n"
    "After=network.target\n"
    "[Service]\n"
    "Type=oneshot\n"
    "ExecStart=/usr/local/bin/backup.sh\n"
    "[Install]\n"
    "WantedBy=multi-user.target\n"
)

TIMER = (
    "[Unit]\n"
    "Description=Nightly backup\n"
    "[Timer]\n"
    "OnCalendar=*-*-* 02:00:00\n"
    "Persistent=true\n"
    "[Install]\n"
    "WantedBy=timers.target\n"
)


def strip_ansi(text: str) -> str:
    return re.sub(r"\x1b\[[0-9;]*m", "", text)


def lint_text(text: str, source: str = "t.service") -> Report:
    return lint_unit(parse_unit(text, source), source)


def demo_report() -> Report:
    return lint_unit(parse_unit(FIXTURE.read_text(encoding="utf-8"), "fixtures/web-api.service"),
                     "fixtures/web-api.service")


def rows(rep: Report) -> list[tuple]:
    return [(f.id, f.severity, f.ref, f.line) for f in rep.findings]


def header(meta: str) -> str:
    return "   FINDINGS" + " " * (97 - 11 - len(meta)) + meta


class HelperTests(unittest.TestCase):
    def test_split_command(self):
        self.assertEqual(split_command("/usr/bin/app --port 80"), ("/usr/bin/app", "--port 80"))
        self.assertEqual(split_command("-/usr/bin/app"), ("/usr/bin/app", ""))
        self.assertEqual(split_command("-@+/usr/bin/app -x"), ("/usr/bin/app", "-x"))
        self.assertEqual(split_command("!./bin/app"), ("./bin/app", ""))
        self.assertEqual(split_command(":bin/app --x"), ("bin/app", "--x"))
        self.assertEqual(split_command("  app  "), ("app", ""))
        self.assertEqual(split_command("---"), ("", ""))
        self.assertEqual(split_command(""), ("", ""))
        self.assertEqual(split_command("-"), ("", ""))

    def test_shell_operator(self):
        cases = [
            ("/usr/bin/app | tee /tmp/x", "|"),
            ("/usr/bin/curl -fsS http://x/ || true", "||"),
            ("/usr/bin/a && /usr/bin/b", "&&"),
            ("/bin/a ; /bin/b", ";"),
            ("/usr/bin/app > /var/log/app.log", ">"),
            ("/usr/bin/app 2>/dev/null", ">"),
            ("/bin/cat < /etc/hosts", "<"),
            ("/usr/bin/app `date`", "`"),
            ("/usr/bin/app $(date +%s)", "$("),
            ("/usr/bin/app --name=a|b", "|"),
        ]
        for value, want in cases:
            with self.subTest(value=value):
                self.assertEqual(shell_operator(value), want)

    def test_shell_operator_ignores_quoted_and_plain_commands(self):
        clean = [
            "/usr/bin/app --port 8080",
            '/bin/sh -c "a | b && c; d"',
            "/bin/sh -c 'a > b < c'",
            '/bin/sh -c "echo \\"|\'',
            "/usr/bin/app --separator='|'",
            "/usr/bin/app \\| /usr/bin/other",
            "/usr/bin/app $PORT ${HOME} %i",
            "/usr/bin/app --flag",
            "",
        ]
        for value in clean:
            with self.subTest(value=value):
                self.assertIsNone(shell_operator(value))

    def test_helpers(self):
        self.assertEqual(trunc("abcdef", 4), "abc…")
        self.assertEqual(trunc("abc", 4), "abc")
        self.assertEqual(Painter(True)("31;1", "x"), "\x1b[31;1mx\x1b[0m")
        self.assertEqual(Painter(False)("31;1", "x"), "x")
        self.assertEqual(plural(1, "section"), "1 section")
        self.assertEqual(plural(0, "section"), "0 sections")
        self.assertEqual(wrap_hanging("", 10, 10, 2), [""])
        self.assertEqual(wrap_hanging("one two three four", 12, 8, 4), ["one two", "    three", "    four"])
        self.assertEqual(wrap_hanging("abcdefghijkl", 10, 6, 2), ["abcdefghij", "  kl"])
        self.assertEqual(wrap_hanging("abcdefghij", 6, 4, 2), ["abcdefgh", "  ij"])  # budget floors at 8

    def test_colors_enabled(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertTrue(colors_enabled(True))
            self.assertFalse(colors_enabled(False))
        with mock.patch.dict(os.environ, {"NO_COLOR": "1"}, clear=True):
            self.assertFalse(colors_enabled())
            self.assertTrue(colors_enabled(True))
        with mock.patch.dict(os.environ, {"FORCE_COLOR": "1"}, clear=True):
            self.assertTrue(colors_enabled())
            self.assertFalse(colors_enabled(False))
        with mock.patch.dict(os.environ, {"NO_COLOR": "1", "FORCE_COLOR": "1"}, clear=True):
            self.assertFalse(colors_enabled())


class ParseTests(unittest.TestCase):
    def test_parse_basic(self):
        unit = parse_unit(CLEAN, "clean.service")
        self.assertEqual(unit.section_order, ["Unit", "Service", "Install"])
        self.assertEqual(unit.section_lines, {"Unit": 1, "Service": 6, "Install": 14})
        self.assertEqual(len(unit.entries), 10)
        self.assertEqual(unit.kind, "service")
        self.assertEqual(unit.kind_label, "service unit")
        self.assertEqual(unit.source, "clean.service")
        first = unit.entries[0]
        self.assertEqual((first.section, first.key, first.value, first.line), ("Unit", "Description", "Web API", 2))
        self.assertEqual(unit.last("Type").value, "simple")
        self.assertEqual(unit.last("Type").line, 7)
        self.assertEqual([e.value for e in unit.get_all("WantedBy", "Install")], ["multi-user.target"])
        self.assertEqual(len(unit.section_entries("Service")), 6)
        self.assertIsNone(unit.last("User", "Unit"))

    def test_kind_and_labels(self):
        self.assertEqual(parse_unit(TIMER).kind, "timer")
        self.assertEqual(parse_unit(TIMER).kind_label, "timer unit")
        socket = "[Socket]\nListenStream=/run/app.sock\n[Install]\nWantedBy=sockets.target\n"
        self.assertEqual(parse_unit(socket).kind, "socket")
        bare = "[Unit]\nDescription=Just a unit\n[Install]\nWantedBy=multi-user.target\n"
        self.assertEqual(parse_unit(bare).kind, "unit")
        self.assertEqual(parse_unit(bare).kind_label, "unit file")
        self.assertEqual(parse_unit(CLEAN.replace("[Service]", "[Service]\nX=1").replace("Description=Web API\n", "")).kind,
                         "service")

    def test_comments_blank_lines_and_crlf(self):
        text = (
            "# saved from /etc/systemd/system/app.service\r\n"
            "   ; indented semicolon comment\r\n"
            "\r\n"
            "[Unit]\r\n"
            "Description=App\r\n"
            "\r\n"
            "[Service]\r\n"
            "ExecStart=/usr/bin/app --x\r\n"
        )
        unit = parse_unit(text)
        self.assertEqual(unit.section_lines["Unit"], 4)
        self.assertEqual([(e.key, e.line) for e in unit.entries],
                         [("Description", 5), ("ExecStart", 8)])
        self.assertEqual(unit.entries[1].value, "/usr/bin/app --x")

    def test_trailing_comment_is_part_of_the_value(self):
        # systemd does not support trailing comments: the # is passed to the program.
        unit = parse_unit("[Service]\nExecStart=/bin/true # not a comment\n")
        self.assertEqual(unit.entries[0].value, "/bin/true # not a comment")

    def test_values_keep_equals_and_trim_spaces(self):
        unit = parse_unit("[Service]\nEnvironment = FOO=bar BAZ=qux  \nExecStart=\n")
        self.assertEqual(unit.entries[0].key, "Environment")
        self.assertEqual(unit.entries[0].value, "FOO=bar BAZ=qux")
        self.assertEqual(unit.entries[1].value, "")

    def test_line_continuation(self):
        text = (
            "[Service]\n"
            "ExecStart=/usr/bin/app \\\n"
            "    --config /etc/app.conf \\\n"
            "    --workers 4\n"
            "ExecStartPost=/usr/bin/notify \\\n"
            "# a comment inside the continuation is skipped\n"
            "    --sent\n"
            "Restart=always\n"
        )
        unit = parse_unit(text)
        self.assertEqual([(e.key, e.value, e.line) for e in unit.entries], [
            ("ExecStart", "/usr/bin/app --config /etc/app.conf --workers 4", 2),
            ("ExecStartPost", "/usr/bin/notify --sent", 5),
            ("Restart", "always", 8),
        ])

    def test_comment_line_is_never_continued(self):
        unit = parse_unit("# comment ending in a backslash \\\n[Unit]\nDescription=x\n")
        self.assertEqual([(e.key, e.value) for e in unit.entries], [("Description", "x")])

    def test_duplicate_sections_are_merged(self):
        text = "[Unit]\nDescription=First\n[Service]\nExecStart=/bin/a\n[Unit]\nAfter=network.target\n"
        unit = parse_unit(text)
        self.assertEqual(unit.section_order, ["Unit", "Service"])
        self.assertEqual(unit.section_lines["Unit"], 1)
        self.assertEqual([e.key for e in unit.section_entries("Unit")], ["Description", "After"])

    def test_parse_errors(self):
        cases = [
            ("", 0, "no directives found"),
            ("# only comments\n\n; another\n", 0, "no directives found"),
            ("Description=orphan\n", 1, "directive Description= appears before any [Section]"),
            ("\n\nKey=value\n", 3, "directive Key= appears before any [Section]"),
            ("[Unit\nDescription=x\n", 1, "malformed section header '[Unit' (expected [Name])"),
            ("[Unit] extra\nDescription=x\n", 1, "malformed section header"),
            ("[]\n", 1, "malformed section header '[]'"),
            ("[Unit]\nnot a directive\n", 2, "expected Key=Value or [Section], got 'not a directive'"),
            ("[Unit]\n=value\n", 2, "invalid directive name ''"),
            ("[Unit]\nDes cription=x\n", 2, "invalid directive name 'Des cription'"),
            ("[Unit]\n1Key=x\n", 2, "invalid directive name '1Key'"),
            ("[Unit]\nDescription=long \\\n", 2, "line continuation at end of file"),
            ("[Unit]\nDescription=ok\n[Unit]\nBroken line\n", 4, "expected Key=Value or [Section], got 'Broken line'"),
        ]
        for text, line, want in cases:
            with self.subTest(text=text):
                with self.assertRaises(UnitError) as ctx:
                    parse_unit(text)
                self.assertEqual(ctx.exception.line, line)
                self.assertIn(want, str(ctx.exception))

    def test_unit_error_default_line(self):
        err = UnitError("boom")
        self.assertEqual(err.line, 0)
        self.assertEqual(str(err), "boom")

    def test_load_unit_and_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            good = Path(tmp) / "app.service"
            good.write_bytes(b"\xef\xbb\xbf[Unit]\nDescription=With BOM\n")
            unit = load_unit(str(good))
            self.assertEqual(unit.entries[0].value, "With BOM")
            self.assertEqual(unit.source, str(good))

            missing = Path(tmp) / "nope.service"
            with self.assertRaises(UnitError) as ctx:
                load_unit(str(missing))
            self.assertEqual(ctx.exception.line, 0)
            self.assertEqual(str(ctx.exception), f"cannot read {missing}: no such file or directory")

            with self.assertRaises(UnitError) as ctx:
                load_unit(tmp)
            self.assertIn("is a directory", str(ctx.exception))

            binary = Path(tmp) / "bad.service"
            binary.write_bytes(b"[Unit]\nDescription=\xff\xfe\n")
            with self.assertRaises(UnitError) as ctx:
                load_unit(str(binary))
            self.assertEqual(str(ctx.exception), f"cannot read {binary}: not valid UTF-8")


class RuleTests(unittest.TestCase):
    def test_demo_fixture(self):
        rep = lint_unit(parse_unit(FIXTURE.read_text(encoding="utf-8"), "fixtures/web-api.service"),
                        "fixtures/web-api.service")
        self.assertEqual(rep.source_file, "fixtures/web-api.service")
        self.assertEqual(rep.kind, "service")
        self.assertEqual((rep.sections, rep.directives), (3, 14))
        self.assertEqual(rep.counts, {"CRIT": 2, "WARN": 6})
        self.assertEqual(rep.exit_code, 2)
        self.assertEqual(rep.findings, [
            Finding("UL003", "CRIT", "Service", 11,
                    "ExecStart ./bin/web-api is relative — systemd requires an absolute path"),
            Finding("UL009", "CRIT", "Service", 12,
                    "2 ExecStart= lines for Type=simple — only Type=oneshot may repeat it"),
            Finding("UL006", "WARN", "Unit", 5,
                    "After=network-online.target without Wants= — ordering only, not pulled in"),
            Finding("UL007", "WARN", "Service", 9,
                    "runs as root — set User= to an unprivileged account"),
            Finding("UL008", "WARN", "Service", 10,
                    "After= is ignored in [Service] — it belongs in [Unit]"),
            Finding("UL004", "WARN", "Service", 13,
                    "ExecStartPost uses shell syntax (|) — arguments are passed literally"),
            Finding("UL004", "WARN", "Service", 14,
                    "ExecStop uses shell syntax (||) — arguments are passed literally"),
            Finding("UL008", "WARN", "Service", 17,
                    "WantedBy= is ignored in [Service] — it belongs in [Install]"),
        ])

    def test_clean_unit_has_no_findings(self):
        rep = lint_text(CLEAN, "clean.service")
        self.assertEqual(rep.findings, [])
        self.assertEqual(rep.counts, {"CRIT": 0, "WARN": 0})
        self.assertEqual(rep.exit_code, 0)
        self.assertEqual((rep.sections, rep.directives), (3, 10))

    def test_ul001_missing_execstart(self):
        rep = lint_text("[Service]\nUser=app\n[Install]\nWantedBy=multi-user.target\n")
        self.assertEqual(rows(rep), [("UL001", "CRIT", "Service", 1)])
        self.assertEqual(rep.findings[0].title, "no ExecStart= — a Type=simple service has nothing to start")
        self.assertEqual(rep.exit_code, 2)

        rep = lint_text("[Service]\nType=notify\nUser=app\nExecStart=\n[Install]\nWantedBy=multi-user.target\n")
        self.assertEqual([(f.id, f.line, f.title) for f in rep.findings], [
            ("UL001", 1, "no ExecStart= — a Type=notify service has nothing to start"),
        ])

        # oneshot units may legitimately have no ExecStart at all
        rep = lint_text("[Service]\nType=oneshot\nUser=app\n[Install]\nWantedBy=multi-user.target\n")
        self.assertEqual(rep.findings, [])

        # an ExecStart in the wrong section does not count
        rep = lint_text("[Unit]\nDescription=x\nExecStart=/usr/bin/app\n[Service]\nUser=app\n"
                        "[Install]\nWantedBy=multi-user.target\n")
        self.assertEqual(sorted(f.id for f in rep.findings), ["UL001", "UL008"])

    def test_ul002_oneshot_restart(self):
        for restart in ("always", "on-success"):
            with self.subTest(restart=restart):
                rep = lint_text(f"[Service]\nType=oneshot\nUser=app\nExecStart=/usr/bin/app\nRestart={restart}\n"
                                "[Install]\nWantedBy=multi-user.target\n")
                self.assertEqual(rows(rep), [("UL002", "CRIT", "Service", 5)])
                self.assertEqual(rep.findings[0].title,
                                 f"Type=oneshot with Restart={restart} — systemd refuses to load the unit")
                self.assertEqual(rep.exit_code, 2)

        for restart in ("on-failure", "on-abnormal", "on-abort", "on-watchdog", "no"):
            with self.subTest(restart=restart):
                rep = lint_text(f"[Service]\nType=oneshot\nUser=app\nExecStart=/usr/bin/app\nRestart={restart}\n"
                                "[Install]\nWantedBy=multi-user.target\n")
                self.assertEqual(rep.findings, [])

        # the same Restart value is fine on other types
        rep = lint_text("[Service]\nType=simple\nUser=app\nExecStart=/usr/bin/app\nRestart=always\n"
                        "[Install]\nWantedBy=multi-user.target\n")
        self.assertEqual(rep.findings, [])

    def test_ul003_relative_exec_paths(self):
        cases = [
            ("ExecStart=./bin/app --serve", "ExecStart", "./bin/app"),
            ("ExecStart=bin/app", "ExecStart", "bin/app"),
            ("ExecStart=-./bin/app", "ExecStart", "./bin/app"),
            ("ExecStart=@bin/app --flag", "ExecStart", "bin/app"),
            ("ExecStartPre=deploy/prepare.sh", "ExecStartPre", "deploy/prepare.sh"),
            ("ExecStop=../stop.sh", "ExecStop", "../stop.sh"),
        ]
        for line, key, token in cases:
            with self.subTest(line=line):
                text = f"[Service]\nType=oneshot\nUser=app\n{line}\n[Install]\nWantedBy=multi-user.target\n"
                if key != "ExecStart":
                    text = f"[Service]\nType=oneshot\nUser=app\nExecStart=/usr/bin/app\n{line}\n" \
                           "[Install]\nWantedBy=multi-user.target\n"
                    want_line = 5
                else:
                    want_line = 4
                rep = lint_text(text)
                found = [f for f in rep.findings if f.id == "UL003"]
                self.assertEqual(len(found), 1)
                self.assertEqual((found[0].severity, found[0].ref, found[0].line), ("CRIT", "Service", want_line))
                self.assertEqual(found[0].title,
                                 f"{key} {token} is relative — systemd requires an absolute path")

        clean = [
            "ExecStart=/usr/bin/app",
            "ExecStart=-/usr/bin/app --x",
            "ExecStart=@/usr/bin/app",
            "ExecStart=app --serve",          # bare names are looked up in systemd's search path
            "ExecStart=%h/bin/app",           # specifiers expand to an absolute path
        ]
        for line in clean:
            with self.subTest(line=line):
                rep = lint_text(f"[Service]\nType=oneshot\nUser=app\n{line}\n[Install]\nWantedBy=multi-user.target\n")
                self.assertEqual([f for f in rep.findings if f.id == "UL003"], [])

    def test_ul003_ignores_lines_cleared_by_an_empty_assignment(self):
        text = (
            "[Service]\nType=simple\nUser=app\n"
            "ExecStart=./bad/app\n"
            "ExecStart=\n"
            "ExecStart=/usr/bin/app\n"
            "[Install]\nWantedBy=multi-user.target\n"
        )
        self.assertEqual(lint_text(text).findings, [])

    def test_ul004_shell_syntax(self):
        cases = [
            ("ExecStart=/usr/bin/app | tee /tmp/app.log", "|"),
            ("ExecStart=/usr/bin/app || true", "||"),
            ("ExecStart=/usr/bin/app && /usr/bin/other", "&&"),
            ("ExecStart=/usr/bin/app ; /usr/bin/other", ";"),
            ("ExecStart=/usr/bin/app > /var/log/app.log", ">"),
            ("ExecStart=/usr/bin/app < /etc/hosts", "<"),
            ("ExecStart=/usr/bin/app `date`", "`"),
            ("ExecStart=/usr/bin/app $(date +%s)", "$("),
            ("ExecStartPost=/usr/bin/curl -fsS http://127.0.0.1:8080/health | logger -t app", "|"),
        ]
        for line, op in cases:
            with self.subTest(line=line):
                key = line.split("=", 1)[0]
                rep = lint_text(f"[Service]\nType=oneshot\nUser=app\nExecStart=/usr/bin/app\n{line}\n"
                                "[Install]\nWantedBy=multi-user.target\n")
                found = [f for f in rep.findings if f.id == "UL004"]
                self.assertEqual(len(found), 1)
                self.assertEqual((found[0].severity, found[0].ref, found[0].line), ("WARN", "Service", 5))
                self.assertEqual(found[0].title,
                                 f"{key} uses shell syntax ({op}) — arguments are passed literally")
                self.assertEqual(rep.exit_code, 1)

        clean = [
            'ExecStart=/bin/sh -c "app | tee /tmp/app.log"',
            "ExecStart=/bin/sh -c 'app > /var/log/app.log'",
            "ExecStart=/usr/bin/app --separator='|'",
            "ExecStart=/usr/bin/app --name=$NAME --home=${HOME}",
            "ExecStart=/usr/bin/app \\| /usr/bin/other",
        ]
        for line in clean:
            with self.subTest(line=line):
                rep = lint_text(f"[Service]\nType=oneshot\nUser=app\n{line}\n[Install]\nWantedBy=multi-user.target\n")
                self.assertEqual([f for f in rep.findings if f.id == "UL004"], [])

    def test_ul005_install_target(self):
        rep = lint_text("[Service]\nType=oneshot\nUser=app\nExecStart=/usr/bin/app\n")
        self.assertEqual(rows(rep), [("UL005", "WARN", "Install", 0)])
        self.assertEqual(rep.findings[0].title, "no [Install] section — the unit cannot be enabled")

        rep = lint_text("[Service]\nType=oneshot\nUser=app\nExecStart=/usr/bin/app\n[Install]\nAlias=app-alias.service\n")
        self.assertEqual(rows(rep), [("UL005", "WARN", "Install", 5)])
        self.assertEqual(rep.findings[0].title,
                         "no WantedBy= or RequiredBy= — systemctl enable has nothing to hook onto")

        rep = lint_text("[Service]\nType=oneshot\nUser=app\nExecStart=/usr/bin/app\n[Install]\nWantedBy=\n")
        self.assertEqual(rows(rep), [("UL005", "WARN", "Install", 5)])

        for hook in ("WantedBy=multi-user.target", "RequiredBy=multi-user.target"):
            rep = lint_text(f"[Service]\nType=oneshot\nUser=app\nExecStart=/usr/bin/app\n[Install]\n{hook}\n")
            self.assertEqual(rep.findings, [])

    def test_ul006_ordering_only_network_targets(self):
        rep = lint_text("[Unit]\nAfter=network-online.target\n[Service]\nType=oneshot\nUser=app\n"
                        "ExecStart=/usr/bin/app\n[Install]\nWantedBy=multi-user.target\n")
        self.assertEqual(rows(rep), [("UL006", "WARN", "Unit", 2)])
        self.assertEqual(rep.findings[0].title,
                         "After=network-online.target without Wants= — ordering only, not pulled in")

        for pull in ("Wants=network-online.target", "Requires=network-online.target"):
            rep = lint_text(f"[Unit]\nAfter=network-online.target\n{pull}\n[Service]\nType=oneshot\nUser=app\n"
                            "ExecStart=/usr/bin/app\n[Install]\nWantedBy=multi-user.target\n")
            self.assertEqual(rep.findings, [])

        # each target has to be named explicitly
        rep = lint_text("[Unit]\nAfter=network.target\nWants=network-online.target\n[Service]\nType=oneshot\n"
                        "User=app\nExecStart=/usr/bin/app\n[Install]\nWantedBy=multi-user.target\n")
        self.assertEqual([(f.id, f.line, f.title) for f in rep.findings], [
            ("UL006", 2, "After=network.target without Wants= — ordering only, not pulled in"),
        ])

        # two targets on one line give two findings, sorted by title
        rep = lint_text("[Unit]\nAfter=network.target network-online.target\n[Service]\nType=oneshot\nUser=app\n"
                        "ExecStart=/usr/bin/app\n[Install]\nWantedBy=multi-user.target\n")
        self.assertEqual([f.title for f in rep.findings], [
            "After=network-online.target without Wants= — ordering only, not pulled in",
            "After=network.target without Wants= — ordering only, not pulled in",
        ])
        self.assertEqual({f.line for f in rep.findings}, {2})

        # unrelated targets, and Wants= in the wrong section, do not help
        for extra in ("After=basic.target", "After=network.target\nWants=network.target", ""):
            rep = lint_text(f"[Unit]\n{extra}\n[Service]\nType=oneshot\nUser=app\nExecStart=/usr/bin/app\n"
                            "[Install]\nWantedBy=multi-user.target\n")
            self.assertEqual([f for f in rep.findings if f.id == "UL006"], [], extra)
        rep = lint_text("[Unit]\nAfter=network-online.target\n[Service]\nType=oneshot\nUser=app\n"
                        "Wants=network-online.target\nExecStart=/usr/bin/app\n[Install]\nWantedBy=multi-user.target\n")
        self.assertEqual(sorted(f.id for f in rep.findings), ["UL006", "UL008"])

    def test_ul007_root(self):
        rep = lint_text("[Service]\nType=oneshot\nExecStart=/usr/bin/app\n[Install]\nWantedBy=multi-user.target\n")
        self.assertEqual(rows(rep), [("UL007", "WARN", "Service", 1)])
        ul7 = [f for f in rep.findings if f.id == "UL007"][0]
        self.assertEqual(ul7.title, "runs as root — no User= directive in [Service]")

        for value in ("User=root", "User="):
            rep = lint_text(f"[Service]\nType=oneshot\n{value}\nExecStart=/usr/bin/app\n"
                            "[Install]\nWantedBy=multi-user.target\n")
            self.assertEqual(rows(rep), [("UL007", "WARN", "Service", 3)])
            self.assertEqual(rep.findings[0].title, "runs as root — set User= to an unprivileged account")

        rep = lint_text("[Service]\nType=oneshot\nUser=webapi\nExecStart=/usr/bin/app\n"
                        "[Install]\nWantedBy=multi-user.target\n")
        self.assertEqual(rep.findings, [])

        # a Group= without User= does not make the service unprivileged
        rep = lint_text("[Service]\nType=oneshot\nGroup=webapi\nExecStart=/usr/bin/app\n"
                        "[Install]\nWantedBy=multi-user.target\n")
        self.assertEqual(rows(rep), [("UL007", "WARN", "Service", 1)])

        # no [Service] section, no UL007
        self.assertEqual(lint_text(TIMER).findings, [])

    def test_ul008_misplaced_directives(self):
        cases = [
            ("Service", "WantedBy=multi-user.target", "WantedBy= is ignored in [Service] — it belongs in [Install]"),
            ("Service", "After=network.target", "After= is ignored in [Service] — it belongs in [Unit]"),
            ("Service", "Description=oops", "Description= is ignored in [Service] — it belongs in [Unit]"),
            ("Install", "Type=simple", "Type= is ignored in [Install] — it belongs in [Service]"),
            ("Install", "ExecStart=/usr/bin/app", "ExecStart= is ignored in [Install] — it belongs in [Service]"),
            ("Unit", "WantedBy=multi-user.target", "WantedBy= is ignored in [Unit] — it belongs in [Install]"),
            ("Unit", "User=app", "User= is ignored in [Unit] — it belongs in [Service]"),
        ]
        for section, line, title in cases:
            with self.subTest(line=line):
                parts = ["[Unit]", "Description=App"]
                want_line = 0
                if section == "Unit":
                    parts.append(line)
                    want_line = len(parts)
                parts += ["[Service]", "Type=oneshot", "User=app", "ExecStart=/usr/bin/app"]
                if section == "Service":
                    parts.append(line)
                    want_line = len(parts)
                parts += ["[Install]", "WantedBy=multi-user.target"]
                if section == "Install":
                    parts.append(line)
                    want_line = len(parts)
                text = "\n".join(parts) + "\n"
                rep = lint_text(text)
                found = [f for f in rep.findings if f.id == "UL008"]
                self.assertEqual(len(found), 1, rows(rep))
                self.assertEqual((found[0].severity, found[0].ref), ("WARN", section))
                self.assertEqual(found[0].title, title)
                self.assertEqual(found[0].line, want_line)

        # a directive in the right place, an unknown key and a non-standard section are not flagged
        rep = lint_text(CLEAN)
        self.assertEqual(rep.findings, [])
        rep = lint_text("[Service]\nType=oneshot\nUser=app\nExecStart=/usr/bin/app\nSlice=app.slice\n"
                        "MemoryMax=256M\n[Install]\nWantedBy=multi-user.target\n")
        self.assertEqual(rep.findings, [])
        rep = lint_text(TIMER.replace("[Timer]\n", "[Timer]\nAfter=basic.target\n"))
        self.assertEqual(rep.findings, [])

    def test_ul009_multiple_execstart(self):
        rep = lint_text("[Service]\nType=simple\nUser=app\nExecStart=/usr/bin/app\nExecStart=/usr/bin/other\n"
                        "[Install]\nWantedBy=multi-user.target\n")
        self.assertEqual(rows(rep), [("UL009", "CRIT", "Service", 5)])
        self.assertEqual(rep.findings[0].title,
                         "2 ExecStart= lines for Type=simple — only Type=oneshot may repeat it")
        self.assertEqual(rep.exit_code, 2)

        rep = lint_text("[Service]\nUser=app\nExecStart=/usr/bin/app\nExecStart=/usr/bin/other\n"
                        "ExecStart=/usr/bin/third\n[Install]\nWantedBy=multi-user.target\n")
        self.assertEqual([(f.id, f.line, f.title) for f in rep.findings if f.id == "UL009"], [
            ("UL009", 4, "3 ExecStart= lines for Type=simple — only Type=oneshot may repeat it"),
        ])

        rep = lint_text("[Service]\nType=notify\nUser=app\nExecStart=/usr/bin/app\nExecStart=/usr/bin/other\n"
                        "[Install]\nWantedBy=multi-user.target\n")
        self.assertEqual([f.title for f in rep.findings if f.id == "UL009"],
                         ["2 ExecStart= lines for Type=notify — only Type=oneshot may repeat it"])

        # oneshot units may list as many as they like
        rep = lint_text("[Service]\nType=oneshot\nUser=app\nExecStart=/usr/bin/a\nExecStart=/usr/bin/b\n"
                        "ExecStart=/usr/bin/c\n[Install]\nWantedBy=multi-user.target\n")
        self.assertEqual(rep.findings, [])

        # several ExecStartPre lines are fine, and an empty ExecStart= resets the list
        rep = lint_text("[Service]\nType=simple\nUser=app\nExecStartPre=/usr/bin/one\nExecStartPre=/usr/bin/two\n"
                        "ExecStart=/usr/bin/app\n[Install]\nWantedBy=multi-user.target\n")
        self.assertEqual(rep.findings, [])
        rep = lint_text("[Service]\nType=simple\nUser=app\nExecStart=/usr/bin/a\nExecStart=\nExecStart=/usr/bin/b\n"
                        "[Install]\nWantedBy=multi-user.target\n")
        self.assertEqual(rep.findings, [])

    def test_ordering_and_exit_codes(self):
        text = (
            "[Unit]\n"
            "Description=Sort check\n"
            "After=network.target\n"
            "[Service]\n"
            "Type=oneshot\n"
            "User=app\n"
            "ExecStart=./rel/app\n"
            "Restart=always\n"
            "ExecStartPost=/usr/bin/true | tee /tmp/x\n"
            "[Install]\n"
            "WantedBy=multi-user.target\n"
        )
        rep = lint_text(text)
        self.assertEqual([(f.id, f.severity, f.line) for f in rep.findings], [
            ("UL003", "CRIT", 7),
            ("UL002", "CRIT", 8),
            ("UL006", "WARN", 3),
            ("UL004", "WARN", 9),
        ])
        self.assertEqual(rep.counts, {"CRIT": 2, "WARN": 2})
        self.assertEqual(rep.exit_code, 2)

        # same line, same severity: tie-break by rule id
        rep = lint_text("[Service]\n[Install]\nWantedBy=multi-user.target\n")
        self.assertEqual([(f.id, f.line) for f in rep.findings], [("UL001", 1), ("UL007", 1)])
        self.assertEqual(rep.exit_code, 2)

        rep = lint_text(WARN_ONLY, "warn.service")
        self.assertEqual(rows(rep), [("UL006", "WARN", "Unit", 3), ("UL007", "WARN", "Service", 4)])
        self.assertEqual((rep.counts, rep.exit_code), ({"CRIT": 0, "WARN": 2}, 1))
        self.assertEqual(lint_text(CLEAN).exit_code, 0)

    def test_to_dict_and_json(self):
        rep = demo_report()
        doc = {"tool": "unitlint", "version": VERSION, **rep.to_dict()}
        self.assertEqual(doc["file"], "fixtures/web-api.service")
        self.assertEqual(doc["unit_type"], "service")
        self.assertEqual((doc["sections"], doc["directives"]), (3, 14))
        self.assertEqual(doc["summary"], {"critical": 2, "warnings": 6})
        self.assertEqual(doc["exit_code"], 2)
        self.assertEqual(doc["findings"][0], {
            "id": "UL003", "severity": "CRIT", "ref": "Service", "line": 11,
            "title": "ExecStart ./bin/web-api is relative — systemd requires an absolute path",
        })
        self.assertEqual(len(doc["findings"]), 8)
        text = as_json(rep)
        self.assertTrue(text.endswith("\n"))
        self.assertNotIn(ANSI, text)
        self.assertEqual(json.loads(text), doc)
        self.assertEqual(demo_report().kind_label, "service unit")


class RenderTests(unittest.TestCase):
    def test_demo_layout(self):
        out = render(demo_report(), color=False)
        self.assertNotIn(ANSI, out)
        lines = out.splitlines()
        self.assertEqual(len(lines), 17)
        for i, line in enumerate(lines):
            self.assertLessEqual(len(line), 101, (i, len(line), line))
        want = [
            " unitlint 1.0.0  systemd unit file linter" + " " * 48 + "service unit",
            RULE,
            " file        fixtures/web-api.service · 3 sections · 14 directives · service unit",
            " checks      UL001–UL009 · ExecStart · oneshot restarts · paths · shell syntax · install · root",
            " result      2 critical · 6 warnings",
            RULE,
            header("2 critical · 6 warnings"),
            "   CRIT  UL003 Service  ExecStart ./bin/web-api is relative — systemd requires an absolute path",
            "   CRIT  UL009 Service  2 ExecStart= lines for Type=simple — only Type=oneshot may repeat it",
            "   WARN  UL006 Unit     After=network-online.target without Wants= — ordering only, not pulled in",
            "   WARN  UL007 Service  runs as root — set User= to an unprivileged account",
            "   WARN  UL008 Service  After= is ignored in [Service] — it belongs in [Unit]",
            "   WARN  UL004 Service  ExecStartPost uses shell syntax (|) — arguments are passed literally",
            "   WARN  UL004 Service  ExecStop uses shell syntax (||) — arguments are passed literally",
            "   WARN  UL008 Service  WantedBy= is ignored in [Service] — it belongs in [Install]",
            RULE,
            " verdict     2 critical · 6 warnings — fix the ExecStart lines before the next reload · exit 2",
        ]
        self.assertEqual(lines, want)
        self.assertEqual(len(lines[0]), 101)
        self.assertEqual(len(lines[6]), 97)

    def test_coloured_output_only_adds_codes(self):
        plain = render(demo_report(), color=False)
        coloured = render(demo_report(), color=True)
        self.assertEqual(strip_ansi(coloured), plain)
        for code in ("\x1b[1;36m unitlint 1.0.0", "\x1b[31;1mCRIT", "\x1b[33;1mWARN",
                     "\x1b[31;1m2 critical", "\x1b[33;1m6 warnings",
                     "\x1b[31;1m2 critical · 6 warnings — fix"):
            self.assertIn(code, coloured)

    def test_clean_report(self):
        rep = lint_text(CLEAN, "clean.service")
        lines = render(rep, color=False).splitlines()
        self.assertEqual(lines, [
            " unitlint 1.0.0  systemd unit file linter" + " " * 48 + "service unit",
            RULE,
            " file        clean.service · 3 sections · 10 directives · service unit",
            " checks      UL001–UL009 · ExecStart · oneshot restarts · paths · shell syntax · install · root",
            " result      0 critical · 0 warnings",
            RULE,
            header("0 critical · 0 warnings"),
            " No findings: one absolute ExecStart, an unprivileged user and an [Install] target.",
            RULE,
            " verdict     unit file is clean — absolute paths, least privilege and a proper [Install] · exit 0",
        ])
        for i, line in enumerate(lines):
            self.assertLessEqual(len(line), 101, (i, len(line), line))

    def test_warning_only_report(self):
        rep = lint_text(WARN_ONLY, "warn.service")
        self.assertEqual((rep.counts, rep.exit_code), ({"CRIT": 0, "WARN": 2}, 1))
        lines = render(rep, color=False).splitlines()
        self.assertEqual(lines, [
            " unitlint 1.0.0  systemd unit file linter" + " " * 48 + "service unit",
            RULE,
            " file        warn.service · 3 sections · 5 directives · service unit",
            " checks      UL001–UL009 · ExecStart · oneshot restarts · paths · shell syntax · install · root",
            " result      0 critical · 2 warnings",
            RULE,
            header("0 critical · 2 warnings"),
            "   WARN  UL006 Unit     After=network.target without Wants= — ordering only, not pulled in",
            "   WARN  UL007 Service  runs as root — no User= directive in [Service]",
            RULE,
            " verdict     2 warnings · 0 critical — review these directives when convenient · exit 1",
        ])

    def test_non_service_clean_report(self):
        rep = lint_text(TIMER, "nightly.timer")
        self.assertEqual((rep.kind, rep.findings), ("timer", []))
        lines = render(rep, color=False).splitlines()
        self.assertEqual(lines, [
            " unitlint 1.0.0  systemd unit file linter" + " " * 50 + "timer unit",
            RULE,
            " file        nightly.timer · 3 sections · 4 directives · timer unit",
            " checks      UL001–UL009 · ExecStart · oneshot restarts · paths · shell syntax · install · root",
            " result      0 critical · 0 warnings",
            RULE,
            header("0 critical · 0 warnings"),
            " No findings: every directive is in the right section and the install target is present.",
            RULE,
            " verdict     unit file is clean — absolute paths, least privilege and a proper [Install] · exit 0",
        ])

    def test_singular_wording(self):
        rep = lint_text("[Service]\nType=oneshot\nUser=app\nExecStart=/usr/bin/app\n[Install]\nAlias=app.service\n",
                        "one.service")
        self.assertEqual((rep.counts, rep.exit_code), ({"CRIT": 0, "WARN": 1}, 1))
        lines = render(rep, color=False).splitlines()
        self.assertEqual(lines[4], " result      0 critical · 1 warning")
        self.assertEqual(lines[6], header("0 critical · 1 warning"))
        self.assertEqual(lines[-1], " verdict     1 warning · 0 critical — review these directives when convenient · exit 1")

    def test_long_paths_refs_and_titles_stay_in_frame(self):
        long_file = "/etc/systemd/system/" + "very-long-override-dropin/" * 6 + "web-api.service"
        rep = Report(
            source_file=long_file,
            kind="service",
            sections=3,
            directives=2,
            # render() expects findings already sorted, as lint_unit() returns them
            findings=[
                Finding("UL003", "CRIT", "Service", 5, "short title"),
                Finding("UL004", "WARN", "VeryLongSectionName", 9,
                        "ExecStart " + "word ".join(f"arg{i}" for i in range(40))),
            ],
            counts={"CRIT": 1, "WARN": 1},
            exit_code=2,
        )
        lines = render(rep, color=False).splitlines()
        for i, line in enumerate(lines):
            self.assertLessEqual(len(line), 101, (i, len(line), line))
        self.assertRegex(lines[2], r"^ file        ….*web-api\.service · 3 sections · 2 directives · service unit$")
        self.assertEqual(lines[7], "   CRIT  UL003 Service  short title")
        self.assertTrue(lines[8].startswith("   WARN  UL004 VeryLon… ExecStart arg0word"), lines[8])
        cont = lines[9:-2]
        self.assertGreaterEqual(len(cont), 2)
        for line in cont:
            self.assertTrue(line.startswith(" " * 24) and not line.startswith(" " * 25), repr(line))
        self.assertEqual(lines[-2], RULE)
        self.assertTrue(lines[-1].startswith(" verdict     1 critical · 1 warning — fix"))

    def test_verdicts_fit_for_all_exit_codes(self):
        for counts, code in (({"CRIT": 0, "WARN": 0}, 0), ({"CRIT": 0, "WARN": 1}, 1),
                             ({"CRIT": 1, "WARN": 0}, 2), ({"CRIT": 9, "WARN": 12}, 2)):
            rep = Report("x.service", "service", 3, 1, [], counts, code)
            lines = render(rep, color=False).splitlines()
            for line in lines:
                self.assertLessEqual(len(line), 101, (code, counts, line))


def run_cli(argv, env=None):
    out, err = io.StringIO(), io.StringIO()
    with mock.patch.dict(os.environ, env or {}, clear=False), redirect_stdout(out), redirect_stderr(err):
        try:
            code = unitlint.main(argv)
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else 2
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def test_version_and_help(self):
        self.assertEqual(run_cli(["version"]), (0, f"unitlint {VERSION}\n", ""))
        self.assertEqual(run_cli(["--version"])[:2], (0, f"unitlint {VERSION}\n"))
        for argv in ([], ["help"], ["-h"], ["--help"]):
            code, out, err = run_cli(argv)
            self.assertEqual((code, err), (0, ""), argv)
            self.assertIn("usage: unitlint", out)
            self.assertIn("Exit codes: 0 no findings", out)

    def test_bad_usage_exits_two(self):
        for argv in (["check"], ["frobnicate"], ["check", "a.service", "--bogus"], ["demo", "extra"]):
            with self.subTest(argv=argv):
                code, out, err = run_cli(argv)
                self.assertEqual((code, out), (2, ""))
                self.assertIn("usage: unitlint", err)

    def test_demo_plain_and_json(self):
        expected = demo_report()
        code, out, err = run_cli(["demo", "--no-color"])
        self.assertEqual((code, err), (2, ""))
        self.assertEqual(out, render(expected, color=False))
        code, out, err = run_cli(["demo", "--json"])
        self.assertEqual((code, err), (2, ""))
        self.assertEqual(out, as_json(expected))
        self.assertNotIn(ANSI, out)
        doc = json.loads(out)
        self.assertEqual((doc["tool"], doc["version"], doc["file"]), ("unitlint", VERSION, "fixtures/web-api.service"))
        self.assertEqual((doc["unit_type"], doc["sections"], doc["directives"]), ("service", 3, 14))
        self.assertEqual(doc["summary"], {"critical": 2, "warnings": 6})
        self.assertEqual(doc["exit_code"], 2)
        self.assertEqual(doc["findings"][0]["id"], "UL003")

    def test_check_file_clean_warn_critical(self):
        with tempfile.TemporaryDirectory() as tmp:
            clean = Path(tmp) / "clean.service"
            clean.write_text(CLEAN, encoding="utf-8")
            code, out, err = run_cli(["check", str(clean), "--no-color"])
            self.assertEqual((code, err), (0, ""))
            self.assertIn(f"clean.service · 3 sections · 10 directives · service unit", out)
            self.assertIn("No findings:", out)
            self.assertIn("· exit 0", out)
            self.assertNotIn(ANSI, out)

            warn = Path(tmp) / "warn.service"
            warn.write_text(WARN_ONLY, encoding="utf-8")
            code, out, err = run_cli(["check", str(warn), "--json"])
            self.assertEqual((code, err), (1, ""))
            doc = json.loads(out)
            self.assertEqual((doc["file"], doc["summary"], doc["exit_code"]),
                             (str(warn), {"critical": 0, "warnings": 2}, 1))
            self.assertEqual([f["id"] for f in doc["findings"]], ["UL006", "UL007"])

            code, out, _ = run_cli(["check", str(warn), "--no-color"])
            self.assertEqual(code, 1)
            self.assertIn("· exit 1", out)

            code, out, err = run_cli(["check", str(FIXTURE), "--json"])
            self.assertEqual((code, err), (2, ""))
            self.assertEqual(json.loads(out)["summary"], {"critical": 2, "warnings": 6})

            # flags may come before or after the file
            a = run_cli(["check", "--json", str(warn)])
            b = run_cli(["check", str(warn), "--json"])
            self.assertEqual(a, b)

    def test_bad_inputs_exit_two(self):
        missing = ROOT / "missing.service"
        code, out, err = run_cli(["check", str(missing)])
        self.assertEqual((code, out), (2, ""))
        self.assertEqual(err, f"unitlint: cannot read {missing}: no such file or directory\n")

        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.service"
            bad.write_text("[Unit]\nDescription=x\nnot a directive\n", encoding="utf-8")
            for extra in ([], ["--json"]):
                code, out, err = run_cli(["check", str(bad)] + extra)
                self.assertEqual((code, out), (2, ""))
                self.assertEqual(err, f"unitlint: {bad}: line 3: expected Key=Value or [Section], got 'not a directive'\n")

            empty = Path(tmp) / "empty.service"
            empty.write_text("# nothing yet\n", encoding="utf-8")
            code, out, err = run_cli(["check", str(empty)])
            self.assertEqual((code, out), (2, ""))
            self.assertEqual(err, f"unitlint: {empty}: no directives found (expected a systemd unit file starting with [Unit])\n")

            code, out, err = run_cli(["check", tmp])
            self.assertEqual((code, out), (2, ""))
            self.assertEqual(err, f"unitlint: cannot read {tmp}: is a directory\n")

            cont = Path(tmp) / "cont.service"
            cont.write_text("[Service]\nExecStart=/usr/bin/app \\\n", encoding="utf-8")
            code, out, err = run_cli(["check", str(cont)])
            self.assertEqual((code, out), (2, ""))
            self.assertEqual(err, f"unitlint: {cont}: line 2: line continuation at end of file\n")

    def test_colour_flags(self):
        code, out, _ = run_cli(["demo", "--color"], {"NO_COLOR": "", "FORCE_COLOR": ""})
        self.assertEqual(code, 2)
        self.assertIn(ANSI, out)
        self.assertEqual(strip_ansi(out), render(demo_report(), color=False))
        code, out, _ = run_cli(["demo", "--color", "--no-color"])
        self.assertNotIn(ANSI, out)
        code, out, _ = run_cli(["demo"], {"NO_COLOR": "", "FORCE_COLOR": "1"})
        self.assertIn(ANSI, out)
        code, out, _ = run_cli(["demo", "--json", "--color"])
        self.assertNotIn(ANSI, out)
        json.loads(out)
        code, out, err = run_cli(["check", str(FIXTURE), "--color"], {"NO_COLOR": "", "FORCE_COLOR": ""})
        self.assertEqual((code, err), (2, ""))
        self.assertIn(ANSI, out)
        literal = lint_unit(parse_unit(FIXTURE.read_text(encoding="utf-8"), str(FIXTURE)), str(FIXTURE))
        self.assertEqual(strip_ansi(out), render(literal, color=False))

    def test_subprocess_entrypoint(self):
        proc = subprocess.run([sys.executable, str(ROOT / "unitlint.py"), "demo", "--json"],
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["summary"], {"critical": 2, "warnings": 6})
        proc = subprocess.run([sys.executable, str(ROOT / "unitlint.py"), "version"], capture_output=True, text=True)
        self.assertEqual((proc.returncode, proc.stdout), (0, f"unitlint {VERSION}\n"))
        # the bundled fixture resolves regardless of the caller's working directory
        with tempfile.TemporaryDirectory() as tmp:
            proc = subprocess.run([sys.executable, str(ROOT / "unitlint.py"), "demo", "--no-color"],
                                  capture_output=True, text=True, cwd=tmp)
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertEqual(proc.stdout, render(demo_report(), color=False))


if __name__ == "__main__":
    unittest.main()
