# Sherlock upgrade: extract, display and report the evidence

Built on your current project (v9 + the event inventory). Nothing was rewritten from scratch: the parsers, rules, case manager,
registry support and CLI are the ones you have; new code was added beside them and a few files were extended.

## 1. Root cause of the original extraction problem
I did not have your Crownjewel-2 CSVs, so this is established from the code and from the numbers in your own output (3 logs, 1,232
converted records, 1 event kept):
1. `EvtxCsvParser` handled about eight event ids in a `switch`, and its `default:` branch threw every other row away. Rows with
   unsupported ids were only counted in the inventory.
2. Even for the ids it handled, it read a few columns (UserName, RemoteHost, PayloadData1) and ignored the named EventData in
   the Payload column, where the process, command line, task, share, service name and so on live.
3. `analyze` printed counts and the first five evidence lines of each finding. There was no command to see events, a timeline, or a
   single record, and findings had no separate confidence or record references.

## 2. Files
Copy these into your project (folders as in the zip: `src/main/java/...` for main code, `src/test/java/...` for tests).
MODIFIED (13): Main.java, cases/EvidenceProcessor.java, dfir/EvtxCsvParser.java, dfir/EvtxRunner.java, dfir/RegipyRunner.java,
dfir/ToolConfig.java, dfir/rules/SuspiciousCommandRule.java, dfir/rules/WindowsEventRule.java, dfir/triage/EvidenceCatalog.java,
model/Finding.java, model/LogEvent.java, src/test/java/dfir/EvtxCsvParserTest.java, src/test/java/dfir/EvtxRunnerTest.java
NEW (12): cases/AnalysisEngine.java, cases/InvestigationResults.java, cases/ResultsView.java, dfir/EventDataExtractor.java,
dfir/rules/FindingEnricher.java, dfir/rules/Risky.java, dfir/rules/WindowsActivityRule.java, dfir/rules/WindowsCorrelationRule.java,
src/test/java/cases/AnalysisEngineTest.java, src/test/java/dfir/EvtxEventExtractionTest.java, src/test/java/dfir/EvtxFixture.java,
src/test/java/dfir/WindowsRulesTest.java
(The lists are against the v8 package. If you already applied v9 and the inventory change, some of these are already in place; copying
all of them is safe.) The analysis pipeline moved out of `Main.analyze` into `cases/AnalysisEngine`, so it can be tested; behaviour for
the Linux, shellbag and registry evidence is unchanged (same event and finding counts as before on every earlier test set).

## 3. What was implemented
- **Every readable record is kept.** Each CSV row becomes exactly one event. Ids with dedicated handling get a type and fields; all
  others become generic `WINDOWS_EVENT` events with the fields that could be read. Records are classified: PARSED, PARTIAL (expected field
  missing, with a note), UNSUPPORTED (kept as generic), MISSING_TIMESTAMP and INVALID (kept as "unplaced" records: listed in the report and
  events.csv, not on the timeline). A cap of 250,000 generic events per file (`max.generic.events`) protects memory; typed events are never
  capped, and anything over the cap is counted and reported, not silently lost.
- **Named EventData first, PayloadData as fallback.** The Payload JSON is read by field name (no column positions); PayloadData1-6 and
  ExecutableInfo are used only when a named field is missing. Fields kept: event id, record number, event record id, timestamp, computer,
  account, domain, source address (plus the raw text), destination address when named, process, process id, parent process, command line,
  executable path, scheduled-task name, action and XML, share name and path, Kerberos service, status and encryption type, credential target,
  group name, logon type, workstation, registry/file object paths, and every named field (as `field.<Name>`). The original payload is kept
  (shortened above 3,000 characters, with the row reference to the full record).
- **Traceability.** Every event carries `raw_ref`, for example `SECURITY.evtx record 4412 via SECURITY-ad171fd0.csv row 120`.
- **Automatic workflow.** `scan <dir>` identifies evidence, converts EVTX, extracts registry hives, parses everything, builds the timeline,
  runs the rules, correlates, prints the results (A inventory, B extracted events, C key-event timeline, D findings, E summary) and saves the
  report. `triage <dir>` still previews a folder first. `analyze` reruns it.
- **Commands.** `events` (20 per page; `events <word>` filters by event id, type, account, address, process, command, file; `events page 2`),
  `event <n>` (everything about one record, with related events), `timeline [page]`, `findings`, `findings <n>`, `info <n>` (now also shows the
  derived file, hash, tool and version), `analyze`, `save` (saves the case and refreshes the report), `catalog`, `scan`, `quit`.
- **Findings** carry title, severity, confidence (separate), time, explanation, why flagged, event ids, evidence files, record ids, key fields,
  supporting events and related events. Findings from older rules get a cautious default confidence and reason from `FindingEnricher`.
- **Report** `reports/investigation-report.txt` with the ten sections you listed; `timeline/events.csv` has every event with all main fields;
  `timeline/timeline.csv` and `findings/findings.txt` are kept.
- **Detection and correlation** (all evidence-based, none claims compromise): process command lines (credential and directory-database
  tooling, download through built-in tools, encoded PowerShell, discovery commands as information only); scheduled tasks with risky actions;
  Kerberos failures, bursts of RC4 service tickets, many different service tickets; shares created and administrative shares accessed remotely;
  Credential Manager bursts; group enumeration by processes outside the Windows folder; risky service installs; failed logons followed by a
  success; and a remote logon (4624 type 3 or 10) followed within 30 minutes by unusual activity from the same account name.
  Ordinary activity (notepad, svchost, AES tickets for machine accounts, vendor updater tasks, IPC$, TrustedInstaller) is only summarised at INFO.

## 4. Event ids supported with dedicated handling
4688 process creation; 4698, 4699, 4700, 4701, 4702 scheduled tasks; 4768, 4769 Kerberos; 5140, 5142, 5143, 5144, 5145 network shares;
4799 group enumeration; 5379, 5380, 5381, 5382 credential manager; 4624, 4625 logons; 4720 account created; 7045 service installed;
1102, 104 log cleared; 1149 RDP connection (not a proven interactive login); 4104 PowerShell script block; SmartScreen debug records.
Every other id is preserved as a generic event.

## 5. Evidence types
Read directly: auth.log/secure/messages/syslog, wtmp, btmp, shadow, shell history, mongod.log, web access logs, shellbag JSON.
Converted automatically: `.evtx` (EvtxECmd), `UsrClass.dat` and `NTUSER.DAT` (regipy: shellbags, UserAssist, Run, RunOnce, TypedPaths, RecentDocs).
Read after you convert them: MFTECmd CSV ($MFT, $J), PECmd Prefetch CSV, EvtxECmd CSV. Recognised but not analysed: raw `$MFT`, `$J`, `.pf`,
disk images, archives, registry transaction logs, other registry hives. The inventory says "NOT ANALYSED" with the reason for each, and
the evidence is only marked analysed when its content was actually parsed.

## 6. Tests executed (actual results)
Run on my machine with a minimal stand-in for `junit.framework.TestCase`, because Maven Central is not reachable from my environment.
They use only the JUnit 3 API (your pom has junit 3.8.1). I have NOT run `mvn test`.
```
dfir.EvtxCsvParserTest              8 passed, 0 failed
dfir.EvtxEventExtractionTest        12 passed, 0 failed
dfir.WindowsRulesTest               13 passed, 0 failed
dfir.EvtxRunnerTest                 10 passed, 0 failed
cases.EvidenceProcessorTest         5 passed, 0 failed
cases.AnalysisEngineTest            7 passed, 0 failed
dfir.RegistryParsersTest            9 passed, 0 failed
dfir.RegipyIntegrationTest          3 passed, 0 failed
```
Total: 67 passed, 0 failed with real regipy 6.5.0 and real sample hives (regipy's own test data); in a clean environment the 3 integration
tests skip themselves and 67 still pass. New coverage: EVTX parsing, event-id recognition, EventData extraction, PayloadData and ExecutableInfo
fallback, raw-record preservation, missing fields, invalid timestamps, unsupported ids, process creation, scheduled tasks, Kerberos, shares,
credential access, timeline ordering, evidence references, finding generation, report sections, paging, normal activity not flagged,
no duplicate events on a rerun, and the existing registry tests.
Not tested: real EvtxECmd output (the fixtures follow EvtxECmd's documented column layout and the usual Windows event field names; I have
not seen your Crownjewel-2 CSVs), real HTB evidence, and `mvn`.

## 7. Known limitations
- Field names follow the standard Windows event schemas. If EvtxECmd writes a field differently on your files, the event is kept (PARTIAL or
  generic) and `event <n>` shows the original payload; tell me which and I will map it.
- Raw `$MFT`/`$J` are not converted automatically (MFTECmd workflow still manual). Transaction logs are not replayed. OpenSavePidlMRU is not
  supported (no regipy plugin). RecentDocs is an unvalidated regipy plugin and low confidence.
- 4688 command lines exist only if command-line auditing was on. 1149 is a connection event, not a login.
- Rule thresholds (5 failures, 5 RC4 tickets, 10 credential reads, 30-minute correlation window) are my choices and can be wrong either way.
- The terminal shows the first 15 events, the first 25 key events and details of the first 10 flagged findings; everything is in the paged
  commands and the report.

## 8. Maven build (not run by me)
```
cd /home/twon/Desktop/Sherlock/sherlock
mvn -q clean test        # compile and run the tests
mvn -q clean package     # build target/sherlock-0.0.1-SNAPSHOT.jar
```
## 9. Running Sherlock
Eclipse: Run As > Java Application on `Main` (the working folder must be the project folder so `config/sherlock.properties` is found),
or from a terminal in the project folder after building: `java -cp target/classes Main`.
```
triage <folder>      # preview what will be read
scan <folder>        # convert, parse, correlate, show results, save the report
events / events 4688 / event 12 / timeline / findings / findings 3
save
```
## 10. Example output (real output from the test fixture, a made-up domain-controller log; shortened)
```
 INVESTIGATION RESULTS  DFIR-2026-001  example
==================================================
A. EVIDENCE INVENTORY (1 file(s), 1 analysed)
  1. /tmp/dc/Security-fixture.csv
     EvtxECmd event log CSV | 17.5 KB | SHA-256 114e1f9905935ca35196867bc31b4a25c25006dc071214b8a37b4aee264ee24f
     ANALYSED (37 rows, 35 on the timeline)

Notes (1):
  - Security-fixture.csv: 2 record(s) had no usable timestamp or event id; kept as unplaced records, not on the timeline


B. EXTRACTED EVENTS: 35 on the timeline, 2 unplaced (no usable timestamp or event id)
   Windows records understood: 33 parsed, 2 unsupported, 1 invalid, 1 missing timestamp
   Security-fixture.csv: 37 rows, 35 on the timeline, 2 unplaced; most common: 4769 (Security-Auditing) x7; 4688 (Security-Auditing) x6; 4625 (Security-Auditing) x6; 4624
    #  time (UTC)          id     type              account / address        detail
    1  2026-03-10 08:55:01 4624   LOGIN_SUCCESS     alice                    Successful logon type 2 for FORELA\alice
    2  2026-03-10 08:56:10 4688   PROCESS_CREATED   alice                    Process created: C:\Windows\System32\notepad.exe cmd: notepad.exe rep...
    3  2026-03-10 08:57:00 4769   KERBEROS_TICKET   alice@10.10.1.20         Kerberos service ticket requested for alice service DC01$ from 10.10.... [F16]
    4  2026-03-10 08:58:00 4702   SCHEDULED_TASK    SYSTEM                   Scheduled task updated: \Google\GoogleUpdateTaskMachineUA action: C:\... [F17]
    5  2026-03-10 09:00:00 7045   SERVICE_INSTALLED                          Service installed: Windows Modules Installer image C:\Windows\servici... [F18]
    6  2026-03-10 10:00:00 4625   FAILED_PASSWORD   administrator@10.10.5.9  Failed logon type 3 for FORELA\administrator from 10.10.5.9 status 0x... [F1,F7]
    7  2026-03-10 10:00:05 4625   FAILED_PASSWORD   administrator@10.10.5.9  Failed logon type 3 for FORELA\administrator from 10.10.5.9 status 0x... [F1,F7]
    8  2026-03-10 10:00:10 4625   FAILED_PASSWORD   administrator@10.10.5.9  Failed logon type 3 for FORELA\administrator from 10.10.5.9 status 0x... [F1,F7]
   ... (28 more)

C. TIMELINE OF KEY EVENTS (events that support a flagged finding, in time order)
    #  time (UTC)          id     type              account / address        detail
    6  2026-03-10 10:00:00 4625   FAILED_PASSWORD   administrator@10.10.5.9  Failed logon type 3 for FORELA\administrator from 10.10.5.9 status 0x... [F1,F7]
    7  2026-03-10 10:00:05 4625   FAILED_PASSWORD   administrator@10.10.5.9  Failed logon type 3 for FORELA\administrator from 10.10.5.9 status 0x... [F1,F7]
    8  2026-03-10 10:00:10 4625   FAILED_PASSWORD   administrator@10.10.5.9  Failed logon type 3 for FORELA\administrator from 10.10.5.9 status 0x... [F1,F7]
    9  2026-03-10 10:00:15 4625   FAILED_PASSWORD   administrator@10.10.5.9  Failed logon type 3 for FORELA\administrator from 10.10.5.9 status 0x... [F1,F7]
   10  2026-03-10 10:00:20 4625   FAILED_PASSWORD   administrator@10.10.5.9  Failed logon type 3 for FORELA\administrator from 10.10.5.9 status 0x... [F1,F7]
   11  2026-03-10 10:00:25 4625   FAILED_PASSWORD   administrator@10.10.5.9  Failed logon type 3 for FORELA\administrator from 10.10.5.9 status 0x... [F1,F7]
   12  2026-03-10 10:05:00 4624   LOGIN_SUCCESS     svc_backup@10.10.5.9     Successful logon type 3 for FORELA\svc_backup from 10.10.5.9 [F2,F3,F7]
   ...

F1  Brute force from 10.10.5.9
  Severity:      HIGH   (how serious it would be if true)
  Confidence:    HIGH   (how well the evidence supports it)
  Time:          2026-03-10 10:00:00  to  2026-03-10 10:00:25
  Explanation:   6 failed passwords between 2026-03-10T10:00:00.100 and 2026-03-10T10:00:25.100. Accounts targeted: administrator.
  Why flagged:   More than 4 failed passwords from one address were counted in the logs.
  Event IDs:     4625
  Evidence file: Security-fixture.csv
  Record IDs:    Security-fixture.csv#106, Security-fixture.csv#107, Security-fixture.csv#108, Security-fixture.csv#109, Security-fixture.csv#110, Security-fixture.csv#11
  Key fields:    user=administrator; ip=10.10.5.9; auth_status=0xc000006d; logon_type=3  (first supporting event)
  Supporting events (6 of 6):
    6  2026-03-10 10:00:00 4625   FAILED_PASSWORD   administrator@10.10.5.9  Failed logon type 3 for FORELA\administrator from 10.10.5.9 status 0x...
    7  2026-03-10 10:00:05 4625   FAILED_PASSWORD   administrator@10.10.5.9  Failed logon type 3 for FORELA\administrator from 10.10.5.9 status 0x...
    8  2026-03-10 10:00:10 4625   FAILED_PASSWORD   administrator@10.10.5.9  Failed logon type 3 for FORELA\administrator from 10.10.5.9 status 0x...
    9  2026-03-10 10:00:15 4625   FAILED_PASSWORD   administrator@10.10.5.9  Failed logon type 3 for FORELA\administrator from 10.10.5.9 status 0x...
   10  2026-03-10 10:00:20 4625   FAILED_PASSWORD   administrator@10.10.5.9  Failed logon type 3 for FORELA\administrator from 10.10.5.9 status 0x...
   11  2026-03-10 10:00:25 4625   FAILED_PASSWORD   administrator@10.10.5.9  Failed logon type 3 for FORELA\administrator from 10.10.5.9 status 0x...
  Related events (same account or address nearby, not part of the evidence):
   12  2026-03-10 10:05:00 4624   LOGIN_SUCCESS     svc_backup@10.10.5.9     Successful logon type 3 for FORELA\svc_backup from 10.10.5.9

   ...

E. INVESTIGATION SUMMARY
What was observed:
  - 35 event(s) from 1 analysed file(s), between 2026-03-10 08:55:01 and 2026-03-10 10:33:00.
  - Most common event types: KERBEROS_TICKET x8, FAILED_PASSWORD x6, PROCESS_CREATED x5, LOGIN_SUCCESS x2, NETWORK_SHARE x2, SCHEDULED_TASK x2, SERVICE_INSTALLED x2, WIND
What may be suspicious:
  - F1 [HIGH severity, HIGH confidence] Brute force from 10.10.5.9
  - F2 [HIGH severity, MEDIUM confidence] Successful login after failures from 10.10.5.9
  - F3 [HIGH severity, MEDIUM confidence] Remote logon followed by unusual activity: svc_backup from 10.10.5.9
  - F4 [HIGH severity, MEDIUM confidence] Credential or directory-database tooling by svc_backup
  - F5 [HIGH severity, HIGH confidence] Event log cleared at 2026-03-10T10:25
  - F6 [HIGH severity, MEDIUM confidence] Suspicious PowerShell by svc_backup
  - F7 [MEDIUM severity, LOW confidence] 10.10.5.9 used 2 different accounts
  - F8 [MEDIUM severity, LOW confidence] Local group enumerated by a process outside the Windows folder: Administrators
  - F9 [MEDIUM severity, LOW confidence] Several RC4 Kerberos service tickets requested by svc_backup
  - F10 [MEDIUM severity, MEDIUM confidence] Scheduled task updated with an unusual action: \Microsoft\Windows\Updater
What supports it:
  - Each finding lists the events behind it, with evidence file and record ids ('findings <number>', 'event <number>'). The raw records are in timeline/events.csv.
What is unknown or limited:
  - 2 Windows event(s) have no dedicated analysis yet and are kept as generic events (most common ids: 4634 x1, 4672 x1). Browse them with 'events <id>'.
  - 2 record(s) had no usable timestamp or event id and are not on the timeline (listed in the report).
  - Findings are leads, not conclusions. Severity says how serious something would be if true; confidence says how well the evidence supports it.

Report saved: /tmp/invex/DFIR-2026-001/reports/investigation-report.txt
Events (all fields): /tmp/invex/DFIR-2026-001/timeline/events.csv
Commands: events | event <n> | timeline | findings | findings <n> | info <n> | analyze | save | quit
```
