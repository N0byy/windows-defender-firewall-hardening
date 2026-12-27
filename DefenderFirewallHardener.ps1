#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Hardening, auditing, log analysis, and rollback script for Microsoft
    Defender Antivirus, ASR rules, and Windows Defender Firewall.
.PARAMETER Mode
    Optional. 'A', 'I', 'L', 'D', 'DI', 'R', 'E', 'S', or 'F'.
.PARAMETER BackupDir
    Optional folder path for exported backups or restore source.
.PARAMETER SkipSignatureUpdate
    Optional switch to skip Update-MpSignature.
.LICENSE
    MIT License

    Copyright (c) 2026 Noby aka Derealization

    Permission is hereby granted, free of charge, to any person obtaining a copy
    of this software and associated documentation files (the "Software"), to deal
    in the Software without restriction, including without limitation the rights
    to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
    copies of the Software, and to permit persons to whom the Software is
    furnished to do so, subject to the following conditions:

    The above copyright notice and this permission notice shall be included in all
    copies or substantial portions of the Software.

    THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
    IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
    FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
    AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
    LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
    OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
    SOFTWARE.
#>

[CmdletBinding()]
param (
    [ValidateSet("A", "I", "L", "D", "DI", "R", "E", "S", "F",
                  "a", "i", "l", "d", "di", "r", "e", "s", "f")]
    [string]$Mode,
    [string]$BackupDir = "$env:USERPROFILE\Desktop\DefenderFirewall_Backup_$(Get-Date -Format 'yyyyMMdd_HHmmss')",
    [switch]$SkipSignatureUpdate
)

$ErrorActionPreference = "Stop"

# --- ASR Rule Catalog (Action: 0 = Disabled, 1 = Block, 2 = Audit, 6 = Warn) ---
$asrCatalog = @(
    @{ Id = "56a863a9-875e-4185-98a7-b882c64b5ce5"; Name = "Block abuse of exploited vulnerable signed drivers" },
    @{ Id = "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2"; Name = "Block credential stealing from lsass.exe" },
    @{ Id = "e6db77e5-3df2-4cf1-b95a-636979351e5b"; Name = "Block persistence through WMI event subscription" },
    @{ Id = "7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c"; Name = "Block Adobe Reader from creating child processes" },
    @{ Id = "d4f940ab-401b-4efc-a7ad-5f206c68aa72"; Name = "Block all Office apps from creating child processes" },
    @{ Id = "3b576869-a4ec-4529-8536-b80a7769e899"; Name = "Block Office apps from creating executable content" },
    @{ Id = "75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84"; Name = "Block Office apps from injecting code into other processes" },
    @{ Id = "26190899-1602-49e8-8b27-eb1d0a1ce869"; Name = "Block Office communication app from creating child processes" },
    @{ Id = "be9ba2d9-53ea-4cdc-84e5-9b1eeee46550"; Name = "Block executable content from email client and webmail" },
    @{ Id = "01443614-cd74-433a-b99e-2ecdc07bfc25"; Name = "Block executable files unless meeting prevalence/age/trusted list" },
    @{ Id = "5beb7efe-fd9a-4556-801d-275e5ffc04cc"; Name = "Block execution of potentially obfuscated scripts" },
    @{ Id = "d3e037e1-3eb8-44c8-a917-57927947596d"; Name = "Block JS/VBScript from launching downloaded executables" },
    @{ Id = "b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4"; Name = "Block untrusted and unsigned processes from USB" },
    @{ Id = "c1db55ab-c21a-4637-bb3f-a12568109d35"; Name = "Use advanced protection against ransomware activity" },
    @{ Id = "d1e49aac-8f56-4280-b9ba-993a6d77406c"; Name = "Block process creations originating from PSExec and WMI commands" },
    @{ Id = "33ddedf1-c6e0-47cb-833e-de6133960387"; Name = "Block rebooting machine in Safe Mode" },
    @{ Id = "c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb"; Name = "Block use of copied or impersonated system tools" },
    @{ Id = "92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b"; Name = "Block Win32 API calls from Office macros" },
    @{ Id = "a8f5898e-1dc8-49a9-9878-85004b8a61e6"; Name = "Block Webshell creation for Servers" }
)

# --- High-Risk LOLBins for Optional Outbound Firewall Block Rules ---
$lolBinPaths = @(
    "$env:SystemRoot\System32\mshta.exe",
    "$env:SystemRoot\System32\wscript.exe",
    "$env:SystemRoot\System32\cscript.exe",
    "$env:SystemRoot\System32\regsvr32.exe"
)

# --- Helper Functions ---
function Show-Banner {
    $esc = [char]27
    $red = "$esc[91m"
    $rst = "$esc[0m"
    $line = "=" * 64

    Clear-Host
    Write-Host ($red + $line + $rst)
    Write-Host ($red + ' _   _ ______________  __' + $rst)
    Write-Host ($red + '^| \ ^| ^| _  ^| ___ \ \ / /' + $rst)
    Write-Host ($red + '^|  \^| ^| ^| ^| ^|_/ /\\ V / ' + $rst)
    Write-Host ($red + '^| . ` ^| ^| ^| ^|    /  \ /  ' + $rst)
    Write-Host ($red + '^|^\  ^| \ \_/ / |\ \  | |  ' + $rst)
    Write-Host ($red + '^|_\ ^|\___/\___/\_| \_|  ' + $rst)
    Write-Host ''
    Write-Host '        windows defender and firewall hardening script'
    Write-Host ('          ' + $red + 'Made By Derealization AKA Noby' + $rst)
    Write-Host ($red + $line + $rst)
    Write-Host ''
}

function Ask-YesNo {
    param (
        [string]$Prompt,
        [bool]$DefaultYes = $true
    )
    $hint = if ($DefaultYes) { "[Y/n]" } else { "[y/N]" }
    $resp = Read-Host "$Prompt $hint"
    if ([string]::IsNullOrWhiteSpace($resp)) { return $DefaultYes }
    return ($resp.Trim().ToLower().StartsWith("y"))
}

function Ask-RunMode {
    Write-Host "`nChoose execution mode:" -ForegroundColor Cyan
    Write-Host "  [A]  Automatic           - Runs full Defender/Firewall hardening (ASR in Audit)"
    Write-Host "  [I]  Interactive         - Choose presets or pick every setting & ASR rule"
    Write-Host "  [L]  List                - View everything this script can do (no changes)"
    Write-Host "  [D]  Dry run             - Preview full Automatic plan (no changes)"
    Write-Host "  [DI] DryRunAsInteractive - Pick options interactively, then preview (no changes)"
    Write-Host "  [R]  Restore             - Roll back from backup & remove script LOLBin rules"
    Write-Host "  [E]  Events              - Inspect Defender ASR audit/block Event Viewer logs"
    Write-Host "  [S]  Status              - Check Defender/Firewall posture, ASR rules & exclusions"
    Write-Host "  [F]  Firewall log        - Summarize top blocked ports & source IPs from pfirewall.log"
    while ($true) {
        $choice = (Read-Host "Enter A, I, L, D, DI, R, E, S, or F").Trim().ToUpper()
        if ($choice -in @("A", "I", "L", "D", "DI", "R", "E", "S", "F")) {
            return $choice
        }
        Write-Warning "Please enter A, I, L, D, DI, R, E, S, or F."
    }
}

function Test-TamperProtection {
    try {
        $status = Get-MpComputerStatus
        if ($status.IsTamperProtected) {
            Write-Warning "Tamper Protection is ENABLED. Windows Security may block or revert some Set-MpPreference changes."
        }
        else {
            Write-Host "Tamper Protection status: Disabled (re-enable in Windows Security after hardening)." -ForegroundColor DarkYellow
        }
    }
    catch {
        Write-Warning "Could not query Tamper Protection status: $($_.Exception.Message)"
    }
}

function Show-AsrPosture {
    param (
        [array]$Catalog,
        $MpPreference
    )

    $ids     = @($MpPreference.AttackSurfaceReductionRules_Ids)
    $actions = @($MpPreference.AttackSurfaceReductionRules_Actions)
    $map     = @{}

    for ($i = 0; $i -lt [Math]::Min($ids.Count, $actions.Count); $i++) {
        if (-not [string]::IsNullOrWhiteSpace($ids[$i])) {
            $map[$ids[$i].ToString().ToLower()] = [int]$actions[$i]
        }
    }

    Write-Host "`n[ASR Rules Posture]" -ForegroundColor Cyan
    foreach ($rule in $Catalog) {
        $key = $rule.Id.ToLower()
        $state = if ($map.ContainsKey($key)) {
            switch ($map[$key]) {
                0       { "0 (Disabled)" }
                1       { "1 (Block)" }
                2       { "2 (Audit)" }
                6       { "6 (Warn)" }
                default { "$($map[$key]) (Other)" }
            }
        }
        else {
            "Not Set"
        }
        Write-Host ("  {0,-15} {1}" -f $state, $rule.Name)
    }
}

function Show-StatusDashboard {
    Write-Host "`n============= DEFENDER & FIREWALL POSTURE CHECK =============" -ForegroundColor Green
    $mpStatus = Get-MpComputerStatus
    $mpPref   = Get-MpPreference
    $fwProf   = Get-NetFirewallProfile

    Write-Host "`n[Defender Status]" -ForegroundColor Cyan
    Write-Host "  AntivirusEnabled:        $($mpStatus.AntivirusEnabled)"
    Write-Host "  RealTimeProtection:      $($mpStatus.RealTimeProtectionEnabled)"
    Write-Host "  BehaviorMonitor:         $($mpStatus.BehaviorMonitorEnabled)"
    Write-Host "  IsTamperProtected:       $($mpStatus.IsTamperProtected)"
    Write-Host "  PUAProtection:           $($mpPref.PUAProtection)"
    Write-Host "  NetworkProtection:       $($mpPref.EnableNetworkProtection)"
    Write-Host "  ControlledFolderAccess:  $($mpPref.EnableControlledFolderAccess)"
    Write-Host "  CloudBlockLevel:         $($mpPref.CloudBlockLevel)"
    Write-Host "  CatchupFullScan:         $(-not [bool]$mpPref.DisableCatchupFullScan)"
    Write-Host "  CatchupQuickScan:        $(-not [bool]$mpPref.DisableCatchupQuickScan)"

    Write-Host "`n[Defender Exclusions Audit]" -ForegroundColor Cyan
    Write-Host "  ExclusionPath:           $(if ($mpPref.ExclusionPath) { $mpPref.ExclusionPath -join ', ' } else { 'None' })"
    Write-Host "  ExclusionExtension:      $(if ($mpPref.ExclusionExtension) { $mpPref.ExclusionExtension -join ', ' } else { 'None' })"
    Write-Host "  ExclusionProcess:        $(if ($mpPref.ExclusionProcess) { $mpPref.ExclusionProcess -join ', ' } else { 'None' })"
    Write-Host "  CFA Allowed Apps:        $(if ($mpPref.ControlledFolderAccessAllowedApplications) { $mpPref.ControlledFolderAccessAllowedApplications -join ', ' } else { 'None' })"
    Write-Host "  CFA Protected Folders:   $(if ($mpPref.ControlledFolderAccessProtectedFolders) { $mpPref.ControlledFolderAccessProtectedFolders -join ', ' } else { 'Default Only' })"

    Write-Host "`n[Firewall Profiles]" -ForegroundColor Cyan
    foreach ($p in $fwProf) {
        Write-Host ("  {0,-8} Enabled={1,-5} Inbound={2,-6} Outbound={3,-6} LogBlocked={4}" -f `
            $p.Name, $p.Enabled, $p.DefaultInboundAction, $p.DefaultOutboundAction, $p.LogBlocked)
    }

    Show-AsrPosture -Catalog $asrCatalog -MpPreference $mpPref
    Write-Host "=============================================================" -ForegroundColor Green
}

function Show-FirewallLogSummary {
    $logPath = "$env:SystemRoot\System32\LogFiles\Firewall\pfirewall.log"
    Write-Host "`n--- Firewall Blocked Traffic Summary ($logPath) ---" -ForegroundColor Cyan
    if (-not (Test-Path $logPath)) {
        Write-Warning "Firewall log file not found yet at $logPath."
        return
    }

    $allLines = Get-Content $logPath
    $headerLine = $allLines | Where-Object { $_ -like "#Fields:*" } | Select-Object -First 1
    if (-not $headerLine) {
        Write-Warning "Could not locate #Fields: header in $logPath."
        return
    }

    $fields     = ($headerLine -replace "^#Fields:\s*", "") -split "\s+"
    $actionIdx  = [Array]::IndexOf($fields, "action")
    $protoIdx   = [Array]::IndexOf($fields, "protocol")
    $srcIpIdx   = [Array]::IndexOf($fields, "src-ip")
    $dstPortIdx = [Array]::IndexOf($fields, "dst-port")

    if ($actionIdx -lt 0 -or $srcIpIdx -lt 0 -or $dstPortIdx -lt 0) {
        Write-Warning "Required fields (action, src-ip, dst-port) were not found in #Fields: header."
        return
    }

    $minCols = (@($actionIdx, $protoIdx, $srcIpIdx, $dstPortIdx) | Measure-Object -Maximum).Maximum + 1
    $dataLines = $allLines | Where-Object { $_ -and (-not $_.StartsWith("#")) }

    $blocked = foreach ($line in $dataLines) {
        $parts = $line -split "\s+"
        if ($parts.Count -ge $minCols -and $parts[$actionIdx] -eq "DROP") {
            [PSCustomObject]@{
                Action   = $parts[$actionIdx]
                Protocol = if ($protoIdx -ge 0) { $parts[$protoIdx] } else { "-" }
                SrcIP    = $parts[$srcIpIdx]
                DstPort  = $parts[$dstPortIdx]
            }
        }
    }

    $blockedArray = @($blocked)
    if ($blockedArray.Count -eq 0) {
        Write-Host "No DROP entries found in pfirewall.log." -ForegroundColor Yellow
        return
    }

    Write-Host "Total DROP entries parsed: $($blockedArray.Count)"
    Write-Host "`nTop Blocked Destination Ports:" -ForegroundColor Yellow
    $blockedArray | Where-Object { $_.DstPort -ne "-" } | Group-Object DstPort |
        Sort-Object Count -Descending | Select-Object -First 10 Name, Count | Format-Table -AutoSize

    Write-Host "Top Blocked Source IPs:" -ForegroundColor Yellow
    $blockedArray | Group-Object SrcIP |
        Sort-Object Count -Descending | Select-Object -First 10 Name, Count | Format-Table -AutoSize
}

function Show-AsrEvents {
    Write-Host "`n--- Recent Microsoft Defender ASR Events (IDs 1121, 1122, 1125, 1126) ---" -ForegroundColor Cyan
    try {
        $events = Get-WinEvent -FilterHashtable @{
            LogName = "Microsoft-Windows-Windows Defender/Operational"
            Id      = 1121, 1122, 1125, 1126
        } -MaxEvents 25 -ErrorAction Stop

        foreach ($ev in $events) {
            Write-Host ("[{0}] ID {1}: {2}" -f $ev.TimeCreated, $ev.Id, ($ev.Message -split "`n")[0])
        }
    }
    catch {
        Write-Host "No matching ASR audit/block events found (or log is empty)." -ForegroundColor Yellow
    }
}

function Restore-FromBackup {
    param ([string]$Folder)

    if ([string]::IsNullOrWhiteSpace($Folder) -or (-not (Test-Path $Folder))) {
        $Folder = (Read-Host "Enter the full path to your DefenderFirewall_Backup folder").Trim('"')
    }
    if (-not (Test-Path $Folder)) {
        Write-Warning "Backup folder not found: $Folder"
        return
    }

    $prefXml = Join-Path $Folder "MpPreference.xml"
    $fwCsv   = Join-Path $Folder "FirewallProfiles.csv"

    if (Test-Path $prefXml) {
        Write-Host "Restoring Defender preferences from $prefXml..." -ForegroundColor Cyan
        $saved = Import-Clixml $prefXml

        $prefParams = @{}
        foreach ($valProp in @(
            "PUAProtection",
            "MAPSReporting",
            "SubmitSamplesConsent",
            "CloudBlockLevel",
            "CloudExtendedTimeout",
            "EnableNetworkProtection",
            "EnableControlledFolderAccess",
            "ScanAvgCPULoadFactor",
            "QuarantinePurgeItemsAfterDelay"
        )) {
            if ($null -ne $saved.$valProp) {
                $prefParams[$valProp] = $saved.$valProp
            }
        }

        foreach ($boolProp in @(
            "DisableRealtimeMonitoring",
            "DisableBehaviorMonitoring",
            "DisableScriptScanning",
            "DisableRemovableDriveScanning",
            "DisableIOAVProtection",
            "DisableBlockAtFirstSeen",
            "DisableArchiveScanning",
            "DisableEmailScanning",
            "DisableScanningNetworkFiles",
            "DisableCatchupFullScan",
            "DisableCatchupQuickScan"
        )) {
            if ($null -ne $saved.$boolProp) {
                $prefParams[$boolProp] = [bool]$saved.$boolProp
            }
        }

        if ($prefParams.Count -gt 0) {
            Set-MpPreference @prefParams
        }

        $savedIds = @($saved.AttackSurfaceReductionRules_Ids)
        $savedAct = @($saved.AttackSurfaceReductionRules_Actions)
        if ($savedIds.Count -gt 0 -and $savedAct.Count -gt 0) {
            $count = [Math]::Min($savedIds.Count, $savedAct.Count)
            Set-MpPreference `
                -AttackSurfaceReductionRules_Ids ([string[]]@($savedIds[0..($count - 1)])) `
                -AttackSurfaceReductionRules_Actions ([int[]]@($savedAct[0..($count - 1)]))
        }
    }

    if (Test-Path $fwCsv) {
        Write-Host "Restoring Firewall profiles from $fwCsv..." -ForegroundColor Cyan
        foreach ($p in (Import-Csv $fwCsv)) {
            Set-NetFirewallProfile -Name $p.Name `
                -Enabled ([bool]$p.Enabled) `
                -DefaultInboundAction $p.DefaultInboundAction `
                -DefaultOutboundAction $p.DefaultOutboundAction `
                -AllowLocalFirewallRules ([bool]$p.AllowLocalFirewallRules) `
                -AllowLocalIPsecRules ([bool]$p.AllowLocalIPsecRules) `
                -LogBlocked ([bool]$p.LogBlocked) `
                -LogAllowed ([bool]$p.LogAllowed)
        }
    }

    Write-Host "Removing any custom 'Hardening - Block Outbound ...' firewall rules..." -ForegroundColor Cyan
    Get-NetFirewallRule -DisplayName "Hardening - Block Outbound *" -ErrorAction SilentlyContinue | Remove-NetFirewallRule

    Write-Host "Restore completed. Verify with Mode S." -ForegroundColor Green
}

function Show-CapabilitiesList {
    param ([array]$Rules, [array]$LolBins)

    Write-Host "`n================ DEFENDER & FIREWALL CAPABILITIES ================" -ForegroundColor Green
    Write-Host "`n1. Modes: A (Automatic), I (Interactive), L (List), D (Dry run), DI (DryRunAsInteractive), R (Restore), E (Events), S (Status), F (Firewall log)" -ForegroundColor Cyan
    Write-Host "`n2. Defender & Scan Hardening: Realtime, Behavior, Script, USB, IOAV, BlockAtFirstSeen, Archive, Email, NetworkFiles, Catchup scans, Scheduled scans, 30-day quarantine purge, PUA, Cloud/MAPS, Network Protection, Controlled Folder Access." -ForegroundColor Cyan
    Write-Host "`n3. Attack Surface Reduction (ASR) Rules ($($Rules.Count) rules; merged with existing rules; 2 = Audit, 1 = Block)" -ForegroundColor Cyan
    for ($i = 0; $i -lt $Rules.Count; $i++) {
        Write-Host ("   [{0,2}] {1} ({2})" -f ($i + 1), $Rules[$i].Name, $Rules[$i].Id)
    }
    Write-Host "`n4. Firewall Hardening: Domain/Private/Public profiles, Inbound Block, Outbound Allow, 32 MB log, dynamic #Fields: log parser, optional local FW/IPsec rule restriction, optional LOLBin outbound blocks." -ForegroundColor Cyan
    foreach ($bin in $LolBins) { Write-Host "   - LOLBin target: $bin" }
    Write-Host "==================================================================" -ForegroundColor Green
}

function Ask-AsrMode {
    Write-Host "`nChoose ASR enforcement mode for selected rules:" -ForegroundColor Cyan
    Write-Host "  [2] Audit (Logs potential impacts without blocking - Recommended first)"
    Write-Host "  [1] Block (Enforces blocks immediately; test first on your apps)"
    while ($true) {
        $choice = (Read-Host "Select mode [2 or 1, default 2]").Trim()
        if ([string]::IsNullOrWhiteSpace($choice) -or $choice -eq "2") { return 2 }
        if ($choice -eq "1") { return 1 }
        Write-Warning "Please enter 2 or 1."
    }
}

function Select-AsrRules {
    param ([array]$Rules)

    Write-Host "`n--- Select Attack Surface Reduction (ASR) Rules ---" -ForegroundColor Cyan
    for ($i = 0; $i -lt $Rules.Count; $i++) {
        Write-Host ("  [{0,2}] {1}" -f ($i + 1), $Rules[$i].Name)
    }
    Write-Host "`nEnter 'all', 'none', or comma-separated numbers (e.g. 1,2,3,11,14)"

    while ($true) {
        $inputStr = (Read-Host "Your selection [default: all]").Trim().ToLower()
        if ([string]::IsNullOrWhiteSpace($inputStr) -or $inputStr -eq "all") { return $Rules }
        if ($inputStr -eq "none") { return @() }

        $selected = @()
        $valid = $true
        foreach ($token in ($inputStr -split ",")) {
            $num = 0
            if ([int]::TryParse($token.Trim(), [ref]$num) -and $num -ge 1 -and $num -le $Rules.Count) {
                $selected += $Rules[$num - 1]
            }
            else {
                $valid = $false
                break
            }
        }
        if ($valid -and $selected.Count -gt 0) { return ($selected | Select-Object -Unique) }
        Write-Warning "Invalid selection. Use 'all', 'none', or numbers 1-$($Rules.Count)."
    }
}

function Show-DryRunPlan {
    param ([string]$TargetBackupDir, [hashtable]$Cfg)

    Write-Host "`n==================== DRY RUN PREVIEW (NO CHANGES MADE) ====================" -ForegroundColor Magenta
    foreach ($key in @("Backup","SigUpdate","CoreAV","Schedules","CatchupScans","PUA","CloudMAPS","NetworkProt","CFA","Firewall","RestrictLocalFw","BlockLolBins")) {
        Write-Host ("  {0,-18}: {1}" -f $key, $Cfg[$key])
    }
    Write-Host ("  {0,-18}: {1}" -f "BackupDir", $TargetBackupDir)
    Write-Host ("  {0,-18}: {1} rules (Mode {2}, merged)" -f "ASR Rules", $Cfg.AsrRules.Count, $Cfg.AsrMode)
    foreach ($r in $Cfg.AsrRules) { Write-Host "    - $($r.Name) [$($r.Id)]" }
    Write-Host "==========================================================================" -ForegroundColor Magenta
}

# --- Resolve Mode ---
Show-Banner

$selectedMode = if ([string]::IsNullOrWhiteSpace($Mode)) { Ask-RunMode } else { $Mode.ToUpper() }

switch ($selectedMode) {
    "L" { Show-CapabilitiesList -Rules $asrCatalog -LolBins $lolBinPaths; return }
    "E" { Show-AsrEvents; return }
    "R" { Restore-FromBackup -Folder $BackupDir; return }
    "S" { Show-StatusDashboard; return }
    "F" { Show-FirewallLogSummary; return }
}

$isDryRun = ($selectedMode -in @("D", "DI"))
$useInteractive = ($selectedMode -in @("I", "DI"))

$cfg = @{
    Backup          = $true
    SigUpdate       = (-not $SkipSignatureUpdate)
    CoreAV          = $true
    Schedules       = $true
    CatchupScans    = $true
    PUA             = $true
    CloudMAPS       = $true
    NetworkProt     = $true
    CFA             = $false
    Firewall        = $true
    RestrictLocalFw = $false
    BlockLolBins    = $false
    AsrRules        = $asrCatalog
    AsrMode         = 2 # Audit first by default
}

if ($useInteractive) {
    Write-Host "`nChoose a starting preset:" -ForegroundColor Cyan
    Write-Host "  [1] Balanced      (Core AV, Catchup, PUA, Cloud, Network, Firewall, ASR Audit)"
    Write-Host "  [2] Strict Audit  (All Defender, CFA, Firewall, LOLBin block, ASR Audit)"
    Write-Host "  [3] Custom        (Answer every single prompt manually)"
    $preset = (Read-Host "Select preset [1, 2, or 3, default 3]").Trim()

    if ($preset -eq "1") {
        $cfg.CFA = $false; $cfg.RestrictLocalFw = $false; $cfg.BlockLolBins = $false; $cfg.AsrMode = 2
    }
    elseif ($preset -eq "2") {
        $cfg.CFA = $true; $cfg.RestrictLocalFw = $false; $cfg.BlockLolBins = $true; $cfg.AsrMode = 2
    }
    else {
        $cfg.Backup          = Ask-YesNo "Create a backup first?" $true
        $cfg.SigUpdate       = if ($SkipSignatureUpdate) { $false } else { Ask-YesNo "Update Defender signatures?" $true }
        $cfg.CoreAV          = Ask-YesNo "Enable Core AV + Archive, Email, Script, USB & Network file scanning?" $true
        $cfg.Schedules       = Ask-YesNo "Configure scheduled scans & 30-day quarantine purge?" $true
        $cfg.CatchupScans    = Ask-YesNo "Enable catchup quick and full scans for missed schedules?" $true
        $cfg.PUA             = Ask-YesNo "Enable PUA protection?" $true
        $cfg.CloudMAPS       = Ask-YesNo "Enable Cloud/MAPS (Advanced + High + 50s timeout)?" $true
        $cfg.NetworkProt     = Ask-YesNo "Enable Network Protection?" $true
        $cfg.CFA             = Ask-YesNo "Enable Controlled Folder Access?" $false
        $cfg.Firewall        = Ask-YesNo "Harden Firewall profiles (block inbound, 32 MB blocked log)?" $true
        $cfg.RestrictLocalFw = Ask-YesNo "Disable local firewall/IPsec rule merging?" $false
        $cfg.BlockLolBins    = Ask-YesNo "Add outbound block rules for mshta/wscript/cscript/regsvr32?" $false
        $cfg.AsrRules        = Select-AsrRules -Rules $asrCatalog
        if ($cfg.AsrRules.Count -gt 0) { $cfg.AsrMode = Ask-AsrMode }
    }
}

if ($isDryRun) {
    Show-DryRunPlan -TargetBackupDir $BackupDir -Cfg $cfg
    return
}

if ($useInteractive -and -not (Ask-YesNo "`nProceed and apply these selections?" $true)) {
    Write-Host "Cancelled. No changes were made." -ForegroundColor Yellow
    return
}

# --- Start Transcript & Tamper Check ---
$logDir = "$env:USERPROFILE\Desktop\DefenderFirewall_Logs"
New-Item -ItemType Directory -Path $logDir -Force | Out-Null
$transcriptPath = Join-Path $logDir "Harden_$(Get-Date -Format 'yyyyMMdd_HHmmss').log"
Start-Transcript -Path $transcriptPath -Force | Out-Null

try {
    Test-TamperProtection

    if ($cfg.Backup) {
        New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null
        Write-Host "`nBacking up current settings to $BackupDir..." -ForegroundColor Cyan
        Get-MpPreference | Export-Clixml (Join-Path $BackupDir "MpPreference.xml")
        Get-MpComputerStatus | Export-Clixml (Join-Path $BackupDir "MpComputerStatus.xml")
        Get-NetFirewallProfile | Export-Csv (Join-Path $BackupDir "FirewallProfiles.csv") -NoTypeInformation
        Get-NetFirewallRule | Export-Clixml (Join-Path $BackupDir "FirewallRules.xml")
    }

    if ($cfg.SigUpdate) {
        Write-Host "Updating Microsoft Defender signatures..." -ForegroundColor Cyan
        try { Update-MpSignature }
        catch { Write-Warning "Signature update failed or skipped: $($_.Exception.Message)" }
    }

    if ($cfg.CoreAV) {
        Write-Host "Applying Core AV, Archive, Email, and Network file scanning..." -ForegroundColor Cyan
        Set-MpPreference `
            -DisableRealtimeMonitoring $false `
            -DisableBehaviorMonitoring $false `
            -DisableScriptScanning $false `
            -DisableRemovableDriveScanning $false `
            -DisableIOAVProtection $false `
            -DisableBlockAtFirstSeen $false `
            -DisableArchiveScanning $false `
            -DisableEmailScanning $false `
            -DisableScanningNetworkFiles $false `
            -RealTimeScanDirection 0 `
            -CheckForSignaturesBeforeRunningScan $true
    }

    if ($cfg.Schedules) {
        Write-Host "Configuring scheduled scans & quarantine retention..." -ForegroundColor Cyan
        Set-MpPreference `
            -ScanAvgCPULoadFactor 25 `
            -ScanOnlyIfIdleEnabled $true `
            -ScanScheduleDay 1 `
            -ScanScheduleTime (New-TimeSpan -Hours 2) `
            -ScanScheduleQuickScanTime (New-TimeSpan -Hours 12) `
            -QuarantinePurgeItemsAfterDelay 30
    }

    if ($cfg.CatchupScans) {
        Write-Host "Enabling catchup quick and full scans..." -ForegroundColor Cyan
        Set-MpPreference `
            -DisableCatchupFullScan $false `
            -DisableCatchupQuickScan $false
    }

    if ($cfg.PUA) {
        Write-Host "Enabling PUA protection..." -ForegroundColor Cyan
        Set-MpPreference -PUAProtection Enabled
    }

    if ($cfg.CloudMAPS) {
        Write-Host "Enabling Cloud/MAPS protection..." -ForegroundColor Cyan
        Set-MpPreference -MAPSReporting Advanced -SubmitSamplesConsent Always -CloudBlockLevel High -CloudExtendedTimeout 50
    }

    if ($cfg.NetworkProt) {
        Write-Host "Enabling Network Protection..." -ForegroundColor Cyan
        Set-MpPreference -EnableNetworkProtection Enabled
    }

    if ($cfg.CFA) {
        Write-Host "Enabling Controlled Folder Access..." -ForegroundColor Cyan
        Set-MpPreference -EnableControlledFolderAccess Enabled
    }

    if ($cfg.AsrRules.Count -gt 0) {
        Write-Host "Merging and applying $($cfg.AsrRules.Count) ASR rule(s) in mode $($cfg.AsrMode)..." -ForegroundColor Cyan
        $currentPref = Get-MpPreference
        $mergedMap   = @{}
        $existingIds = @($currentPref.AttackSurfaceReductionRules_Ids)
        $existingAct = @($currentPref.AttackSurfaceReductionRules_Actions)

        for ($i = 0; $i -lt [Math]::Min($existingIds.Count, $existingAct.Count); $i++) {
            if (-not [string]::IsNullOrWhiteSpace($existingIds[$i])) {
                $mergedMap[$existingIds[$i].ToString().ToLower()] = [int]$existingAct[$i]
            }
        }

        foreach ($rule in $cfg.AsrRules) {
            $mergedMap[$rule.Id.ToLower()] = [int]$cfg.AsrMode
        }

        [string[]]$finalIds    = @($mergedMap.Keys)
        [int[]]$finalActions = foreach ($k in $finalIds) { [int]$mergedMap[$k] }

        Set-MpPreference -AttackSurfaceReductionRules_Ids $finalIds -AttackSurfaceReductionRules_Actions $finalActions
    }

    if ($cfg.Firewall) {
        Write-Host "Hardening Windows Defender Firewall profiles..." -ForegroundColor Cyan
        $fwLogDir = "$env:SystemRoot\System32\LogFiles\Firewall"
        if (-not (Test-Path $fwLogDir)) { New-Item -ItemType Directory -Path $fwLogDir -Force | Out-Null }
        Set-NetFirewallProfile -Profile Domain, Private, Public `
            -Enabled True `
            -DefaultInboundAction Block `
            -DefaultOutboundAction Allow `
            -NotifyOnListen False `
            -LogAllowed False `
            -LogBlocked True `
            -LogFileName (Join-Path $fwLogDir "pfirewall.log") `
            -LogMaxSizeKilobytes 32767
    }

    if ($cfg.RestrictLocalFw) {
        Write-Host "Restricting local firewall/IPsec rule merging..." -ForegroundColor Cyan
        Set-NetFirewallProfile -Profile Domain, Private, Public -AllowLocalFirewallRules False -AllowLocalIPsecRules False
    }

    if ($cfg.BlockLolBins) {
        Write-Host "Adding outbound block rules for high-risk LOLBins..." -ForegroundColor Cyan
        foreach ($bin in $lolBinPaths) {
            if (Test-Path $bin) {
                $ruleName = "Hardening - Block Outbound $(Split-Path $bin -Leaf)"
                if (-not (Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue)) {
                    New-NetFirewallRule -DisplayName $ruleName -Direction Outbound -Program $bin -Action Block -Profile Any -Enabled True | Out-Null
                }
            }
        }
    }

    Write-Host "`nDone! Mode: $selectedMode | Transcript saved to: $transcriptPath" -ForegroundColor Green
}
finally {
    try { Stop-Transcript | Out-Null } catch { }
}
