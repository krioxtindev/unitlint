# unitlint

**systemd unit file linter.** Lint a `.service` file (or any systemd unit) before it reaches `/etc/systemd/system`: missing or relative `ExecStart`, `Type=oneshot` with an impossible `Restart=` policy, shell syntax that systemd will not interpret, ordering-only `After=network-online.target`, services that run as root, no `[Install]` target, and directives pasted into the wrong section. Zero dependencies, Python 3.10+.

![unitlint demo output](docs/screenshot.png)

```
 unitlint 1.0.0  systemd unit file linter                                                service unit
 ────────────────────────────────────────────────────────────────────────────────────────────────────
 file        fixtures/web-api.service · 3 sections · 14 directives · service unit
 checks      UL001–UL009 · ExecStart · oneshot restarts · paths · shell syntax · install · root
 result      2 critical · 6 warnings
 ────────────────────────────────────────────────────────────────────────────────────────────────────
   FINDINGS                                                               2 critical · 6 warnings
   CRIT  UL003 Service  ExecStart ./bin/web-api is relative — systemd requires an absolute path
   CRIT  UL009 Service  2 ExecStart= lines for Type=simple — only Type=oneshot may repeat it
   WARN  UL006 Unit     After=network-online.target without Wants= — ordering only, not pulled in
   WARN  UL007 Service  runs as root — set User= to an unprivileged account
   WARN  UL008 Service  After= is ignored in [Service] — it belongs in [Unit]
   WARN  UL004 Service  ExecStartPost uses shell syntax (|) — arguments are passed literally
   WARN  UL004 Service  ExecStop uses shell syntax (||) — arguments are passed literally
   WARN  UL008 Service  WantedBy= is ignored in [Service] — it belongs in [Install]
 ────────────────────────────────────────────────────────────────────────────────────────────────────
 verdict     2 critical · 6 warnings — fix the ExecStart lines before the next reload · exit 2
```

## Quick start

```bash
./unitlint.py demo                       # lint the bundled fixtures/web-api.service
./unitlint.py check web-api.service
./unitlint.py check web-api.service --json
python3 -m unittest discover -s tests    # run the tests
```

`unitlint` only reads the file you give it — it never calls `systemctl`. Copy a unit off a server first (`scp host:/etc/systemd/system/web-api.service .`) or pipe it through a file.

## Checks

The parser reads the whole unit; the checks run on `[Unit]`, `[Service]` and `[Install]`. Service-specific rules only apply when the file has a `[Service]` section, so timers, sockets and mounts get the generic checks (UL005, UL006, UL008).

| ID    | Severity | Rule |
|-------|----------|------|
| UL001 | CRIT     | A `[Service]` unit whose `Type=` is not `oneshot` has no `ExecStart=` — there is nothing for systemd to start. `Type=` defaults to `simple`. Lines cleared by an empty `ExecStart=` do not count. |
| UL002 | CRIT     | `Type=oneshot` combined with `Restart=always` or `Restart=on-success`: systemd refuses to load the unit. Other `Restart=` values (`on-failure`, `no`, …) are fine. |
| UL003 | CRIT     | An `Exec*` command starts with a relative path (`./bin/app`, `bin/app`): systemd requires an absolute path. The `-@+!:` prefix characters are stripped before checking, specifiers (`%h/bin/app`) are left alone, and a bare command name (`app`) is accepted because systemd searches a fixed `PATH`. |
| UL004 | WARN     | An `Exec*` command contains unquoted shell syntax — `|`, `||`, `&&`, `;`, `>`, `<`, a backtick or `$(`. No shell runs the command line, so the operator is passed to the program as a literal argument. Quoted text (`/bin/sh -c "a | b"`), escaped `\|` and `$VAR` / `${VAR}` expansions are fine. |
| UL005 | WARN     | There is no `[Install]` section, or it has no non-empty `WantedBy=` / `RequiredBy=` line — `systemctl enable` has nothing to hook onto. `Alias=` alone does not count. |
| UL006 | WARN     | `After=network.target` or `After=network-online.target` in `[Unit]` without that same target listed in `Wants=` or `Requires=` — the ordering is applied but nothing pulls the target in. Each target must be named explicitly. |
| UL007 | WARN     | The service runs as root: no `User=` in `[Service]`, an empty `User=`, or `User=root`. A `Group=` without `User=` does not help. |
| UL008 | WARN     | A known directive sits in the wrong standard section — for example `WantedBy=` in `[Service]`, `After=` in `[Service]`, `ExecStart=` in `[Install]` — and systemd silently ignores it. Keys outside the common table and directives in other sections (`[Timer]`, `[Socket]`, …) are not flagged. |
| UL009 | CRIT     | More than one `ExecStart=` on a service that is not `Type=oneshot`: systemd allows only one. Several `ExecStartPre=`/`ExecStartPost=` lines are fine, and an empty `ExecStart=` resets the list. |

Findings are sorted critical-first, then by line number (then rule id). Exit codes: `0` no findings, `1` warnings only, `2` at least one critical finding or bad input.

## Input format

Any systemd unit file works. The parser understands:

- `[Section]` headers and `Key=Value` lines; spaces around the key and the value are trimmed and `=` inside a value is kept (`Environment=FOO=bar`).
- Comments (`#`, `;`) on their own line only. A `#` at the end of a value is part of the value, exactly as systemd treats it.
- Backslash line continuations: the lines are joined with a single space and the directive keeps the line number of its first line. Comment lines inside a continuation are skipped. A backslash on the last line of the file is an error.
- A UTF-8 BOM and CRLF line endings.
- Repeated sections are merged; repeated scalar keys keep their last value, and an empty `Key=` assignment clears the earlier `Exec*` lines for that key.

Malformed input aborts with the file and line number:

```
unitlint: web-api.service: line 14: expected Key=Value or [Section], got 'WantedBy multi-user.target'
unitlint: web-api.service: line 9: invalid directive name 'Des cription'
unitlint: web-api.service: no directives found (expected a systemd unit file starting with [Unit])
```

Read errors keep their own wording: `unitlint: cannot read nope.service: no such file or directory`.

## Usage

```
unitlint check FILE [--json] [--color|--no-color]
unitlint demo       [--json] [--color|--no-color]
unitlint version
unitlint help
```

- Colours are enabled when stdout is a terminal, or with `--color`; disabled by `--no-color` or a non-empty `NO_COLOR` (`NO_COLOR` beats `FORCE_COLOR`, `--color` beats both). `--json` never contains escape codes.
- Bad usage, unreadable files and parse errors all print one line to stderr and exit `2`.

JSON output:

```json
{
  "tool": "unitlint",
  "version": "1.0.0",
  "file": "fixtures/web-api.service",
  "unit_type": "service",
  "sections": 3,
  "directives": 14,
  "summary": { "critical": 2, "warnings": 6 },
  "findings": [
    {
      "id": "UL003",
      "severity": "CRIT",
      "ref": "Service",
      "line": 11,
      "title": "ExecStart ./bin/web-api is relative — systemd requires an absolute path"
    }
  ],
  "exit_code": 2
}
```

`ref` is the section the finding belongs to (`Unit`, `Service` or `Install`) and `line` is the 1-based line in the source file (`0` when the whole file is affected, as with a missing `[Install]` section). `unit_type` is `service`, `timer`, `socket`, `mount`, … or `unit`. A clean unit has `"findings": []` and `"exit_code": 0`.

### Using it in CI or a pre-commit hook

```bash
# fail the pipeline if the unit has a critical finding
unitlint check deploy/web-api.service --json > unitlint.json || {
  echo "unitlint found problems, see unitlint.json"; exit 1;
}
```

## Project layout

```
unitlint.py            CLI entry point (argparse, exit codes, error formatting)
unitlint_core.py       parser, UL001–UL009 rules, report rendering, JSON output
fixtures/web-api.service   demo unit (3 sections, 14 directives, 8 findings)
tests/test_unitlint.py unittest suite (helpers, parser, rules, rendering, CLI)
docs/screenshot.png    demo run
```

## Tests

```bash
python3 -m unittest discover -s tests
```

45 tests: continuations, comments, BOM and CRLF, duplicate sections, every parse error with its line number, `Exec*` prefix and quote handling, each rule and its boundaries (oneshot restarts, relative vs absolute vs bare paths, quoted and escaped shell operators, network targets pulled in or not, root vs `User=`, misplaced directives, multiple `ExecStart=`), ordering, exit codes, the exact rendered layout within 101 columns, JSON shape, CLI errors and colour precedence.

## License

MIT
