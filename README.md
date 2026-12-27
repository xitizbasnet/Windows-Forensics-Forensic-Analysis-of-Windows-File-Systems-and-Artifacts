# Windows-Forensics-Forensic-Analysis-of-Windows-File-Systems-and-Artifacts
Windows-Forensics-Forensic Analysis of Windows File Systems and Artifacts

## Introduction

Windows file systems (primarily NTFS) and OS artifacts preserve records of file creation, modification, deletion, program execution, and directory navigation. This lab guides analysts through imaging a Windows disk, browsing the file system, extracting and parsing the Master File Table (`$MFT`), inspecting Prefetch execution metadata, and reviewing Shellbags directory-access history.

## Project Objectives and Learning Outcomes

* Acquire a forensically sound disk image (`.E01`) using FTK Imager without altering source evidence.
* Mount and inspect NTFS hierarchies in Autopsy.
* Extract and parse `$MFT` records using `MFTECmd.exe`.
* Examine Prefetch files (`C:\Windows\Prefetch`) and Shellbags artifacts (`NTUSER.DAT` / `UsrClass.dat`).
* Correlate file-system and user-activity evidence to support incident scoping.

## Project Architecture

Imaging is performed on or against the target source into an isolated evidence store. Parsing and analysis run on a dedicated forensic workstation so extracted CSV/JSON artifacts can be reviewed, timeline-correlated, and archived without modifying original evidence.

## Architecture Diagram

```mermaid
flowchart LR
    A[Target Windows Disk / VM] -->|Read-Only Acquisition| B[FTK Imager - .E01 Image + Hash Log]
    B --> C[Autopsy / The Sleuth Kit]
    C -->|Export $MFT| D[MFTECmd.exe --csv]
    C -->|Export User Hives| E[SBECmd.exe -d --csv / ShellBags Explorer]
    C -->|Export C:\Windows\Prefetch| F[Windows File Analyzer]
    D --> G[Analyst Case Review & Timeline]
    E --> G
    F --> G

```

## Lab Environment and Prerequisites

* **Forensic Workstation:** Windows 10/11 or Windows Server with Administrator privileges, sufficient free disk space for `.E01` images, and `.NET` runtime support required by EZTools.
* **Target / Source:** A physical test disk or VM virtual disk (VirtualBox/VMware) containing NTFS data.
* **Baseline Skills:** Windows directory structure, CLI navigation, and basic incident-response concepts.

## Tools and Technologies

* **FTK Imager:** Disk acquisition and verification utility producing `.E01` images and hash manifests.
* **Autopsy (The Sleuth Kit):** Graphical digital forensics platform for browsing NTFS volumes and exporting raw files.
* **MFTECmd.exe (Eric Zimmerman Tools):** Command-line parser for NTFS `$MFT` and related metadata files (`--csv`, `--json`, `--body`).
* **SBECmd.exe / ShellBags Explorer:** CLI and GUI utilities for parsing Shellbags artifacts across user registry hives.
* **Windows File Analyzer (MiTeC):** Desktop viewer for inspecting Windows artifacts including Prefetch files.

## Installation and Configuration

Run installers and CLI commands on the **forensic workstation** (not on a live production host unless explicitly scoped for triage).

1. **FTK Imager:** Install from AccessData/Exterro distribution channels; verify `FTK Imager.exe` launches cleanly.
2. **Autopsy:** Install the matching 64-bit release from the official Sleuth Kit / Autopsy site.
3. **Windows File Analyzer:** Extract/install MiTeC Windows File Analyzer into `C:\Tools\WFA\`.
4. **EZTools (`MFTECmd.exe`, `SBECmd.exe`):** Extract to `C:\Tools\EZTools\` and verify CLI help output.

```powershell
# PowerShell (Forensic Workstation) - verify EZTools binaries
C:\Tools\EZTools\MFTECmd.exe --version
C:\Tools\EZTools\SBECmd.exe --version

```

## Step-by-Step Practical Exercises

### Exercise 1: Creating a Forensic Image using FTK Imager

**Objective:** Create a verified `.E01` disk image and accompanying acquisition hash log.

**Steps:**

1. Open **FTK Imager** as Administrator.
2. Select **File > Create Disk Image**.
3. Choose **Physical Drive** (or **Image File** for lab testing), select the target disk, and click **Finish**.
4. Add the destination path (e.g., `D:\Cases\Case01\disk01`), select **E01** format, configure compression/segmentation, and start imaging with **Verify images after they are created** enabled.

**Configuration / Commands:**
No CLI command required; use the FTK Imager wizard and record the generated `.txt` verification report alongside `D:\Cases\Case01\disk01.E01`.

**Expected Output:** Segmented `.E01` image file(s) and an acquisition log containing MD5/SHA-1 verification hashes.

**Validation:** Confirm the verification report shows zero bad-sector errors and matching pre/post-acquisition hashes.

### Exercise 2: Analyzing File System with Autopsy

**Objective:** Ingest the `.E01` image into Autopsy and inspect core NTFS directories.

**Steps:**

1. Launch **Autopsy** and create a new case (e.g., `Case01_NTFS`).
2. Select **Disk Image or VM File** as the data source and add `D:\Cases\Case01\disk01.E01`.
3. Enable standard ingest modules (or keep defaults for initial browsing) and finish ingestion.
4. Expand the volume tree to review `Users`, `Program Files`, and `Windows`.

**Configuration / Commands:**
No CLI command required; use the Autopsy Data Sources and Directory Tree panes.

**Expected Output:** Populated file-system hierarchy showing allocated and deleted entries across the NTFS volume.

**Validation:** Confirm file counts and volume metadata match the imaged partition layout.

### Exercise 3: Extracting and Analyzing MFT (Master File Table)

**Objective:** Export `$MFT` from Autopsy and parse records into CSV for timeline and deletion analysis.

**Steps:**

1. In Autopsy, locate `$MFT` at the root of the NTFS volume.
2. Export `$MFT` to `D:\Cases\Case01\exports\$MFT`.
3. Run `MFTECmd.exe` from PowerShell using `--csv` (not `-o`).
4. Filter the generated CSV for anomalies, renamed binaries, or deleted entries (`InUse` / timestamps).

**Configuration / Commands:**

```powershell
# PowerShell (Forensic Workstation)
C:\Tools\EZTools\MFTECmd.exe -f "D:\Cases\Case01\exports\$MFT" --csv "D:\Cases\Case01\parsed\mft" --csvf "mft_output.csv"

```

**Expected Output:** Timestamped CSV output (and console log) containing parsed `$MFT` records.

**Validation:** Verify the CSV is non-empty and inspect `ParseErrors` / record counts for truncated or damaged entries.

### Exercise 4: Analyzing Windows Prefetch Files

**Objective:** Inspect Prefetch files (`.pf`) to identify executed binaries, run counts, and last-run timestamps.

**Steps:**

1. Export `C:\Windows\Prefetch` (or relevant `.pf` files) from Autopsy to `D:\Cases\Case01\exports\Prefetch\`.
2. Open **Windows File Analyzer**.
3. Load the exported `.pf` files and review executable names, execution counts, and timestamps.

**Configuration / Commands:**

```powershell
# Optional verification of exported Prefetch files (PowerShell)
Get-ChildItem "D:\Cases\Case01\exports\Prefetch\*.pf" | Select-Object Name, Length, LastWriteTimeUtc

```

**Expected Output:** List of executables with corresponding prefetch hashes, timestamps, and invocation counts.

**Validation:** Cross-check unusual `.pf` entries (e.g., binaries running from `Users\Public` or `Temp`) against Exercise 3 `$MFT` records.

### Exercise 5: Investigating Recent Activity using Shellbags

**Objective:** Extract user registry hives and parse Shellbags to reconstruct folder navigation history.

**Steps:**

1. In Autopsy, export target user profiles (containing `NTUSER.DAT` and `UsrClass.dat`) to `D:\Cases\Case01\exports\Users\`.
2. Run `SBECmd.exe` against the exported directory with `-d` and `--csv`.
3. Review the output CSV (or open hives in ShellBags Explorer) for folder paths and interaction timestamps.

**Configuration / Commands:**

```powershell
# PowerShell (Forensic Workstation)
C:\Tools\EZTools\SBECmd.exe -d "D:\Cases\Case01\exports\Users" --csv "D:\Cases\Case01\parsed\shellbags" --csvf "shellbags.csv"

```

**Expected Output:** CSV report detailing decoded Shellbag entries, paths, and observed timestamps.

**Validation:** Confirm the CSV captures both `NTUSER.DAT` and `UsrClass.dat` artifacts where present.

## Configuration Examples and Commands

| Artifact / Step | Tool | Example Command / Action |
| --- | --- | --- |
| Disk imaging | FTK Imager | `File > Create Disk Image` -> `.E01` + hash log |
| MFT parsing | `MFTECmd.exe` | `MFTECmd.exe -f "<path>\$MFT" --csv "<out_dir>"` |
| Shellbags parsing | `SBECmd.exe` | `SBECmd.exe -d "<users_dir>" --csv "<out_dir>"` |

## Dashboard and Monitoring Examples

File-system forensics is batch-oriented rather than real-time telemetry. For SOC workflows, normalize `MFTECmd` and `SBECmd` CSV/JSON outputs into a case-management index or SIEM lookup table keyed by `Case_ID`, `Host`, and `SHA256`.

## Alerting and Notification Configuration

Trigger analyst review tickets only on validated indicators (e.g., unsigned executables in Prefetch matching newly created `$MFT` entries or Shellbag references to staging folders), attaching evidence hashes rather than raw hive dumps.

## Troubleshooting Guide

| Symptom | Likely Cause | Resolution |
| --- | --- | --- |
| `MFTECmd.exe` rejects `-o` | Invalid flag from draft notes | Use `--csv` (and optional `--csvf`) |
| `SBECmd.exe` rejects `-f` | Directory-oriented CLI expectation | Use `-d` pointing to the exported user folder |
| Missing Shellbags rows | Only partial hive exported | Export both `NTUSER.DAT` and `UsrClass.dat` |
| Prefetch empty on target | Feature disabled or Server role | Confirm OS Prefetch configuration and check alternate execution logs |

## Security Best Practices

* **Write-blocking & integrity:** Record SHA-256 hashes for `.E01` images and exported artifacts before parsing.
* **Least privilege & isolation:** Keep forensic tools and case exports on an air-gapped or segmented workstation.
* **Data minimization:** Redact PII, SIDs, and sensitive paths before committing notes or screenshots to Git.
* **Tool hygiene:** Keep EZTools and Autopsy updated; never store credentials or tokens in the repository.

## Learning Outcomes

Analysts can acquire a Windows disk image, extract `$MFT` and user hives cleanly, parse artifacts with verified CLI flags, and correlate execution and navigation evidence.

## Official Documentation and References

* Eric Zimmerman — `MFTECmd` Repository: [https://github.com/ericzimmerman/mftecmd](https://github.com/ericzimmerman/mftecmd)
* Autopsy / The Sleuth Kit: [https://www.sleuthkit.org/autopsy/](https://www.sleuthkit.org/autopsy/)
* Microsoft Learn — NTFS File System Overview: [https://learn.microsoft.com/windows-server/storage/file-server/ntfs-overview](https://learn.microsoft.com/windows-server/storage/file-server/ntfs-overview)

## Conclusion

Combining FTK Imager and Autopsy for acquisition with `MFTECmd` and `SBECmd` for repeatable parsing establishes a defensible baseline for Windows file-system investigations.

---

 

## Summary of Technical Corrections

* **CLI flags:** Replaced invalid `-o` syntax in `MFTECmd.exe` with `--csv` / `--csvf` and updated `SBECmd.exe` to use `-d` and `--csv`.
* **Artifact scope:** Clarified that Shellbags analysis benefits from both `NTUSER.DAT` and `UsrClass.dat`, and separated acquisition/export steps from parsing.
