# Patch notes: EVTX automation + Windows registry support

Patched on top of the project you uploaded (Archive_5fede8.zip). Same packages, commands, case folder layout and
workflow. No new CLI commands; `scan`, `info`, `analyze`, `catalog`, `save`, `quit` (and the earlier `triage`) do more.

## 1. Modified files (17)
Main.java, cases/CaseStore.java, cases/Investigation.java, cases/InvestigationManager.java, model/LogEvent.java,
dfir/EvidenceClassifier.java, dfir/EvtxCsvParser.java, dfir/EvtxRunner.java (your draft, rewritten in place),
dfir/MiniJson.java (made public), dfir/RegipyRunner.java, dfir/ShellbagParser.java, dfir/triage/EvidenceCatalog.java,
dfir/rules/ArchiveBrowsingRule.java, NetworkShareRule.java, SensitiveFolderRule.java, StagingArchiveRule.java, WindowsEventRule.java

## 2. New files
- dfir/ToolConfig.java: where the tools are (no machine paths in code)
- dfir/ProcessRunner.java: safe process execution (argument list, timeout, captured output and exit code)
- dfir/Outcome.java: SUCCESS / PARTIAL / FAILED / UNSUPPORTED
- dfir/NtuserParser.java: NTUSER.DAT artefacts from regipy JSON
- cases/DerivedEvidence.java, cases/EvidenceProcessor.java: derived-evidence tracking and the convert/extract pass
- dfir/rules/ShellbagSummaryRule.java, dfir/rules/RegistryArtifactRule.java
- config/sherlock.properties (your paths pre-filled; edit if they differ)
- src/test/java/dfir/EvtxCsvParserTest, EvtxRunnerTest, RegistryParsersTest, RegipyIntegrationTest; src/test/java/cases/EvidenceProcessorTest
- docs/PATCH_NOTES.md (this file)

## 3. What changed and why
### EVTX
- `scan` finds every `.evtx` (by name or the ElfFile header), hashes it, converts it with EvtxECmd into
  `<case>/derived/evtx/<name>-<sha8>.csv`, and records original -> CSV in case.json (`derived` section: source path and
  SHA-256, derived path and SHA-256, tool, tool version, timestamp, status, note). Originals are only read.
- Statuses: SUCCESS, PARTIAL (CSV has a header but no records), FAILED (bad header, tool error, timeout, zero-byte or missing CSV),
  UNSUPPORTED (EvtxECmd not configured/not found, `dotnet` missing, .NET runtime missing). One bad file never stops the rest.
- No repeated work: conversion is keyed by original SHA-256; a finished conversion whose CSV still exists and hashes the same is
  never redone. `scan` retries earlier failures; `analyze` retries only unsupported/unprocessed ones (config fixed) and not
  files where the tool already ran and failed.
- Sherlock's own output is never original evidence: files under the cases folder are skipped, even with `scan <dir> all`.
- `analyze` parses the derived CSVs with the existing EvtxCsvParser into the existing LogEvents, timeline and rules. The timeline is
  rebuilt each run, so repeated `analyze` never duplicates events. Identical log content at two paths is parsed once.
- EvtxCsvParser: logons (4624/4625) are no longer dropped for private/loopback/missing IPs (ip left empty, raw remote host kept in
  `remote_host`); event 1149 is now `RDP_CONNECTION` ("the RDP service accepted a connection, not proof of an interactive session");
  every event keeps event id, channel, computer, CSV name, original .evtx path, source name and timestamp; missing columns give warnings;
  a short-row bug (rows with fewer than 3 columns were skipped) was found by a test and fixed.
- Processing summary printed by `scan`/`analyze`: discovered, converted, already converted, partial, failed, unsupported; CSVs parsed; events generated.

### Registry: where shellbag records were lost (diagnosed on real regipy output, not guessed)
I ran your code with regipy 6.5.0 on real hives (see section 6). Stage by stage:
1. hive discovery OK; 2. regipy execution: in your Baggage run it never started (`regipy is not installed or not on PATH`), because an IDE
does not inherit the terminal PATH. Now configured with an absolute path; 3. JSON generation OK; 4. JSON parsing OK (every record parsed);
5. LogEvents OK; 6. timeline OK (all records were in timeline.csv). 7. FINDINGS and 8. CLI display were the loss point: only entries
matching a pattern produced a finding, so a hive with 29 records could show "0 findings" and look empty. Also one finding was wrong:
regipy writes `D:\\AKMonitor` (doubled backslash) and the UNC regex reported local folders as network shares.
Fixes: ShellbagSummaryRule (one visible INFO finding per user and hive); network shares only from entries whose shell type is a network
location; original hive path/hash, extractor + version, registry path, all four timestamps and plugin are stored on every event; output file
names include the hive hash (no collisions between hives of the same user); empty extraction (SUCCESS, 0 records) is reported differently
from failure; wording of every shellbag finding now says shellbags show folder navigation or namespace references, not file open/copy/execute/exfiltration, with a confidence note.

### NTUSER.DAT (regipy 6.5.0 plugins inspected first)
Supported: UserAssist (`user_assist`), Run and RunOnce (`ntuser_persistence`), TypedPaths (`typed_paths`), RecentDocs (`recentdocs`),
shellbags in NTUSER (`ntuser_shellbag_plugin`). NOT supported: OpenSavePidlMRU (regipy 6.5.0 has no plugin for it; not invented).
UserAssist has a per-entry last-run time. Run/RunOnce, TypedPaths and RecentDocs only have the registry KEY's last-write time; that is
used and labelled (`time_basis`), never presented as the time a value was added. Entries with no timestamp are counted in a warning and
kept off the timeline (no invented times). RecentDocs: regipy marks that plugin "unvalidated" (needs `--include-unvalidated`), no test
hive contained RecentDocs data, so its parsing is verified only against the plugin source; findings say low confidence and that a name
does not prove the file was opened. Run/RunOnce values in user-writable folders, script hosts, encoded commands or URLs are flagged.

### Transaction logs
`.LOG1`/`.LOG2` are classified as `Registry transaction log` (never as hives), kept as evidence, and reported as not replayed
(recovery not implemented). When a hive has logs next to it, the extraction note says very recent changes may be missing.

## 4. External tools
- regipy 6.5.0 in your venv (`pip install "regipy[full]"`).
- EvtxECmd (net9 build) + a .NET 9 runtime; keep the `Maps` folder next to EvtxECmd.dll.

## 5. Configuration (config/sherlock.properties, in the project folder; or SHERLOCK_CONFIG=<path>)
Keys: `regipy`, `evtxecmd`, `dotnet`, `timeout.seconds`. Override order: `-Dsherlock.<key>`, env `SHERLOCK_<KEY>`, file, default.
In Eclipse the working directory is the project folder, so `config/sherlock.properties` is found automatically.

## 6. Test results (what was and was NOT run)
- 32 JUnit-style tests, all passing. They were run with a minimal stand-in for `junit.framework.TestCase` because Maven Central is not
  reachable from my environment. They use only the JUnit 3 API (your pom has junit 3.8.1), so `mvn test` should run them: NOT verified here.
- The upload contained no test files, so there were no existing tests to run.
- regipy: the REAL tool ran on REAL hives from the regipy repository's own test data (NTUSER.DAT, UsrClass.dat and LOG1/LOG2), not your Baggage hives.
- EvtxECmd: NOT run. No .NET runtime or EvtxECmd binary is available to me. The runner, statuses, hashing, derived tracking and
  no-reconversion logic were tested with a fake shell script that mimics the command line `-f <file> --csv <dir> --csvf <name>`.
  The first real conversion on your machine is the real test. The CSV column names are the usual EvtxECmd ones; I have not seen your files.
- Regression: earlier test sets give the same results (SSHole 18 events/5 findings, Brutus-style 1305/6, new Linux sets 117/8, Windows set
  29/10; the Windows set gained 1 event because loopback logons are now kept, as requested).

## 7. Outstanding limitations
- Transaction-log replay is not implemented. OpenSavePidlMRU is not supported. RecentDocs is unvalidated in regipy.
- Findings have no separate confidence field; confidence is stated in each description and in event attributes (`confidence`).
- `regipy-plugins-run` runs on the hive as provided; a "dirty" hive may miss the newest changes.
- Event 1149 / 4624 field mapping uses the usual EvtxECmd columns (RemoteHost, PayloadData1); different map versions may differ.
- The RDP, logon and tool findings are leads, not conclusions.

## 8. How to test EVTX automation
1. Install .NET 9 runtime and EvtxECmd; set `evtxecmd=` (path to EvtxECmd.dll) and `dotnet=` in config/sherlock.properties.
2. Run Sherlock, start a case, `scan <folder with .evtx files>`. Expect: `EVTX: N discovered, N converted ...`.
3. `info <n>` on an .evtx shows `Derived: evtx-csv [SUCCESS] by EvtxECmd <version>` and the CSV path and hash. Check `<case>/derived/evtx/`.
4. `scan` the same folder again: `already converted`, no tool run. 5. `analyze`: `Processing summary: EVTX files ...; events generated ...`.
6. Break it on purpose: clear `evtxecmd=` and scan a new folder: files show UNSUPPORTED with the reason; fix the setting and run `analyze`: they convert.

## 9. How to test Shellbags and NTUSER.DAT
1. Set `regipy=/home/twon/dfir-venv/bin/regipy-plugins-run`. 2. `scan` a folder containing `Users/<name>/NTUSER.DAT` and
`Users/<name>/AppData/Local/Microsoft/Windows/UsrClass.dat` (the user is read from the `Users/<name>` part of the path).
3. Expect `Registry hives: ... extracted ...` and `info <n>` showing the derived JSON, hash, regipy version.
4. `analyze`: INFO findings "Shellbag records for <user>: N", "UserAssist programs", "Run autostart entries", TypedPaths and RecentDocs when present.
5. Every record is in `<case>/timeline/timeline.csv`. 6. To run the integration tests: `SHERLOCK_TEST_HIVES=<folder with UsrClass.dat and NTUSER.DAT>`
(for example the regipy repo's `regipy_tests/data`, after `xz -d`) and `SHERLOCK_REGIPY=<path>`; without them those 3 tests skip.
