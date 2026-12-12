# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Mr-Aurevo-X

#Requires -Version 5.1
# Audit.Orchestrator.ps1 - scan complet + resultat agrege

function Invoke-WinAuditFullScan {
    param(
        [string]$Root,
        [string]$LogsDir = $(Join-Path $Root 'logs')
    )

    Initialize-AuditCore -Root $Root
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $all = New-Object System.Collections.Generic.List[object]
    $connections = @()

    $previous = Import-AuditBaseline -LogsDir $LogsDir

    Write-AuditProgress -Phase 'Persistence' -Percent 0 -Detail (L 'Demarrage...' 'Starting...')
    foreach ($f in @(Invoke-AuditPersistenceScan)) { $all.Add($f) }

    Write-AuditProgress -Phase 'Runtime' -Percent 0 -Detail (L 'Demarrage...' 'Starting...')
    foreach ($f in @(Invoke-AuditRuntimeScan)) { $all.Add($f) }

    Write-AuditProgress -Phase 'Reseau' -Percent 0 -Detail (L 'Demarrage...' 'Starting...')
    $netResult = Invoke-AuditNetworkScan
    if ($netResult -and $netResult.PSObject.Properties.Name -contains 'Findings') {
        foreach ($f in @($netResult.Findings)) { $all.Add($f) }
        $connections = @($netResult.Connections)
    }
    else {
        foreach ($f in @($netResult)) { $all.Add($f) }
    }

    Write-AuditProgress -Phase 'Devices' -Percent 0 -Detail (L 'Demarrage...' 'Starting...')
    foreach ($f in @(Invoke-AuditDevicesScan)) { $all.Add($f) }

    Write-AuditProgress -Phase 'Accounts' -Percent 0 -Detail (L 'Demarrage...' 'Starting...')
    foreach ($f in @(Invoke-AuditAccountsScan)) { $all.Add($f) }

    Write-AuditProgress -Phase 'Traces' -Percent 0 -Detail (L 'Demarrage...' 'Starting...')
    foreach ($f in @(Invoke-AuditTracesScan)) { $all.Add($f) }

    Write-AuditProgress -Phase 'Surface' -Percent 0 -Detail (L 'Demarrage...' 'Starting...')
    foreach ($f in @(Invoke-AuditSurfaceScan)) { $all.Add($f) }

    Write-AuditProgress -Phase 'Deduction' -Percent 40 -Detail (L 'Correlations...' 'Correlations...')
    $findings = @($all.ToArray())
    $chains = @(Invoke-AuditDeduce -Findings $findings)

    Write-AuditProgress -Phase 'Deduction' -Percent 55 -Detail (L 'SHA256 suspects...' 'SHA256 of suspicious files...')
    $findings = @(Add-AuditSha256ToFindings -Findings $findings)
    $connections = @(Add-AuditSha256ToConnections -Connections $connections)

    Write-AuditProgress -Phase 'Deduction' -Percent 70 -Detail (L 'Checklist espionnage...' 'Spying checklist...')
    $checklist = Invoke-AuditSpyChecklist -Findings $findings -Connections $connections -Chains $chains

    $score = Get-AuditScore -Findings $findings -Chains $chains
    $cats = @(Get-AuditCategoryStats -Findings $findings)

    $result = [pscustomobject]@{
        GeneratedAt    = (Get-Date).ToString('o')
        Lang           = (Get-AuditLang)
        DurationSec    = [Math]::Round($sw.Elapsed.TotalSeconds, 1)
        ComputerName   = $env:COMPUTERNAME
        UserName       = $env:USERNAME
        Score          = $score
        CategoryStats  = $cats
        Chains         = $chains
        Findings       = $findings
        Connections    = $connections
        Checklist      = $checklist
        Diff           = $null
        BaselinePath   = $null
        Disclaimer     = (L 'Heuristique locale lecture seule - pas un antivirus/EDR.' 'Read-only local heuristics - not an antivirus/EDR.')
    }

    Write-AuditProgress -Phase 'Deduction' -Percent 85 -Detail (L 'Comparatif baseline...' 'Baseline comparison...')
    $result.Diff = Compare-AuditBaseline -PreviousBaseline $previous -Result $result
    $stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
    $result.BaselinePath = Export-AuditBaseline -LogsDir $LogsDir -Result $result -Stamp $stamp

    $sw.Stop()
    $result.DurationSec = [Math]::Round($sw.Elapsed.TotalSeconds, 1)

    Write-AuditProgress -Phase 'Termine' -Percent 100 -Detail ("{0} findings" -f $findings.Count)
    return $result
}
