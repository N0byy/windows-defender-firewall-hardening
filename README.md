# Windows Defender & Firewall Hardener

An interactive PowerShell hardening script for **Microsoft Defender Antivirus**, **Attack Surface Reduction (ASR) rules**, and **Windows Defender Firewall** that backs up current settings, applies configurable protections, inspects logs, and supports rollback.

## Requirements

- **OS:** Windows 10 or Windows 11 / Server with Microsoft Defender Antivirus and Windows Defender Firewall cmdlets available
- **Privileges:** Administrator (`#Requires -RunAsAdministrator`)
- **Tools:** `powershell.exe` with `Defender` and `NetSecurity` cmdlets (`Get-MpComputerStatus`, `Get-MpPreference`, `Set-MpPreference`, `Update-MpSignature`, `Get-NetFirewallProfile`, `Set-NetFirewallProfile`, `New-NetFirewallRule`, `Get-WinEvent`)

## Warning & Safety Notes

> **Create a backup and test in a virtual machine or dry run before enforcing blocks.** This script modifies Microsoft Defender preferences, Attack Surface Reduction (ASR) rules, and Windows Defender Firewall profiles and rules. Enforcing **Block** mode on ASR rules or blocking outbound traffic for living-off-the-land binaries (`LOLBins`) can disrupt legitimate apps, scripts, or administrative tools.

- **ASR Audit vs. Block:** Default and preset modes start ASR rules in **Audit** (`2`) so you can review logs before switching rules to **Block** (`1`).
- **LOLBin outbound blocks:** Blocking outbound connections for `mshta.exe`, `wscript.exe`, `cscript.exe`, or `regsvr32.exe` may affect installers, management scripts, or applications that invoke them over the network.
- **Tamper Protection & policies:** Windows Security **Tamper Protection**, Group Policy, or MDM may block or revert certain preference or firewall changes.
- **Provided "AS IS":** Use at your own risk and test in a non-production or VM environment first.

## Quick Start

1. Download or clone the repository.
2. Open **PowerShell as Administrator** and run the script.
3. Choose a run mode when prompted (or pass `-Mode` directly).

## Run Modes

| Mode | Behavior |
| :--- | :--- |
| **`A` (Automatic)** | Runs full Defender and Firewall hardening with ASR rules set to **Audit** (`2`). |
| **`I` (Interactive)** | Lets you pick a preset (`Balanced`, `Strict Audit`) or choose every setting and ASR rule manually. *(Default)* |
| **`L` (List)** | Displays all supported modes, Defender/Firewall options, ASR rules, and LOLBin targets without making changes. |
| **`D` (Dry run)** | Previews the full **Automatic** hardening plan without modifying settings. |
| **`DI` (DryRunAsInteractive)** | Walks through interactive choices and previews the plan without applying changes. |
| **`R` (Restore)** | Restores backed-up Defender preferences (`MpPreference.xml`) and Firewall profiles (`FirewallProfiles.csv`) and removes script-added outbound LOLBin rules. |
| **`E` (Events)** | Displays recent ASR audit/block events (`1121`, `1122`, `1125`, `1126`) from `Microsoft-Windows-Windows Defender/Operational`. |
| **`S` (Status)** | Shows Defender status, exclusions, Controlled Folder Access details, Firewall profiles, and ASR rule posture. |
| **`F` (Firewall log)** | Dynamically parses `pfirewall.log` using its `#Fields:` header and summarizes top blocked destination ports and source IPs. |

## What It Covers

- **Preflight & Backup:** Warns on **Tamper Protection** status, optionally updates Defender signatures (unless `-SkipSignatureUpdate` is set), exports `MpPreference.xml`, `MpComputerStatus.xml`, `FirewallProfiles.csv`, and `FirewallRules.xml` to `-BackupDir`, and writes a PowerShell transcript log to `%USERPROFILE%\Desktop\DefenderFirewall_Logs`.
- **Defender Core & Scan Protection:** Configures real-time monitoring, behavior monitoring, script scanning, removable drive scanning, IOAV protection, block-at-first-seen, archive scanning, email scanning, network file scanning, real-time scan direction, and signature checks before scans.
- **Schedules, Catchup & Quarantine:** Configures scheduled scan CPU load factor, idle-only scanning, scheduled quick/full scan times, catchup quick/full scans, and 30-day quarantine purge delay.
- **PUA, Cloud/MAPS, Network Protection & CFA:** Enables Potentially Unwanted Application (PUA) protection, advanced MAPS reporting, sample submission consent, high cloud block level with extended timeout, Network Protection, and optional Controlled Folder Access.
- **Attack Surface Reduction (ASR):** Catalog of ASR rules (applied in **Audit** or **Block** mode) merged with existing configured ASR rules rather than overwriting unrelated entries.
- **Windows Defender Firewall:** Hardens `Domain`, `Private`, and `Public` profiles (`Block` inbound, `Allow` outbound, `LogBlocked` enabled, `32767` KB log limit), optional restriction of local firewall/IPsec rule merging, and optional outbound block rules for `mshta.exe`, `wscript.exe`, `cscript.exe`, and `regsvr32.exe`.
- **Auditing, Log Summary & Rollback:** Inspects ASR operational events (`E`), checks current Defender/Firewall posture and exclusions (`S`), summarizes `pfirewall.log` (`F`), and rolls back backed-up settings and
