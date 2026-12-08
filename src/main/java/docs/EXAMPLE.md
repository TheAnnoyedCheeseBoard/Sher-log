# Sherlock - structural example

This file shows, end to end, what you put in, what Sherlock checks, and what it prints.
All output below is real output from a test folder (mock data), shortened a little.

## 1. The library layout

```
Main.java                     menu and dfir> commands
cases/                        Investigation Manager (case ID, case.json, autosave, evidence hashes)
dfir/
  EvidenceClassifier.java     decides what a file is (by name, header line, first bytes)
  *Parser.java                one parser per evidence type -> LogEvent objects
  triage/
    Question.java             the 6 questions an investigation answers
    ArtifactType.java         one evidence type: files, status, checks
    EvidenceCatalog.java      THE list of what Sherlock looks for (edit here when you add a parser)
    Triage.java               read-only folder report
  rules/                      one detection rule per class -> Finding objects
model/                        LogEvent (one normalised event) and Finding (one result)
```

Flow:  file -> EvidenceClassifier -> Parser -> LogEvent list -> Rules -> Findings -> report + timeline.csv

## 2. Example input folder (a Sherlock after you extract the zip)

```
Brutus/
  auth.log
  wtmp
  utmp.py          <- not evidence, ignored by scan
```

## 3. `triage <folder>` - what it will read, what it checks, what is missing

Nothing is modified or recorded in the case. Five sections:

```
================================
         TRIAGE REPORT
================================
Folder:  /tmp/t
Looked at 3 file(s), 207.9 KB. Nothing was modified or recorded.

[1] EVIDENCE SHERLOCK CAN READ NOW (3 file(s))
  Linux auth/syslog log - 1 file(s)
     auth.log
     helps: Who logged in, and from where?; What did they do once inside?; ...
     - Brute force: more than 4 failed passwords from one IP
     - Successful login after failures from the same IP
     - One IP using several accounts
     - New account created, added to sudo/admin, sudo commands run
     - Risky sudo commands (scans, remote scripts, uploads, cover-up)
  Linux wtmp (logins) - 1 file(s)
     wtmp
     ...

[2] RECOGNISED, BUT NOT READABLE YET (0 file(s))
  none

[3] WHAT THE EVIDENCE CAN AND CANNOT ANSWER
  [OK] Who logged in, and from where?
       from: Linux auth/syslog log, Linux wtmp (logins)
  [--] Which files were created, opened or stolen?
       no evidence for this. Look for: Shell history, EvtxECmd event log CSV, MFTECmd CSV ($MFT or $J)
  [--] Did they hide their tracks?
       no evidence for this. Look for: Shell history, EvtxECmd event log CSV
  ...

[4] NOT RECOGNISED, BUT LOOK LIKE LOGS (0)
  none

[5] OTHER FILES IGNORED (0)
```

How to read the markers in section 3:
- `[OK]`  a file Sherlock can read answers this question
- `[..]`  evidence exists but must be converted first (it tells you which)
- `[--]`  nothing in the folder answers it; it names what to look for

## 4. `catalog` - exactly what Sherlock looks for (excerpt)

```
Linux auth/syslog log  [READ]
  files:   auth.log, secure, messages, syslog (not .gz)
  helps:   Who logged in, and from where?; ...
  check:   Brute force: more than 4 failed passwords from one IP
  check:   Successful login after failures from the same IP
  ...
Windows event log (.evtx)  [CONVERT FIRST]
  files:   *.evtx
  prepare: EvtxECmd.exe -d <folder with .evtx> --csv <output folder> --csvf results.csv, then scan the CSV
```

Statuses: READ = Sherlock reads it now; CONVERT FIRST = prepare it with the command shown; NOT YET = recognised only.

## 5. Then the normal flow

```
dfir> scan /path/to/Brutus      records the evidence files and their SHA-256 in the case
dfir> info                      lists them with their type
dfir> analyze 2024              parses, runs every rule, prints findings
dfir> save
```

## 6. What a case folder looks like afterwards

```
investigations/
  DFIR-2026-001/
    case.json                 name, status, evidence list with hashes, findings count, last_updated
    evidence/                 files regipy produced for UsrClass.dat (originals are never touched)
    findings/findings.txt     the report printed by analyze
    timeline/timeline.csv     every parsed event, sorted by time
    audit/audit.log           what was done and when
    hashes/  reports/         reserved
```

## 7. Adding a new evidence type later

1. Write a parser that returns `LogEvent`s (`dfir/XxxParser.java`).
2. Add a `Kind` and a rule for it in `EvidenceClassifier`.
3. Add one `add(...)` entry in `EvidenceCatalog` (name, files, checks). `triage` and `catalog` update by themselves.
4. Add the `case` in `Main.analyze`, and a rule in `dfir/rules/` if it needs a new check.
