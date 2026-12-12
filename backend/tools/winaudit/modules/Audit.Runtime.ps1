# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Mr-Aurevo-X

#Requires -Version 5.1
# Audit.Runtime.ps1 - Processus, typosquat, modules, users

function Get-AuditSystemProcessNames {
    @('svchost','csrss','lsass','services','winlogon','smss','wininit','dwm','explorer','RuntimeBroker','dllhost','conhost','sihost','taskhostw','SearchIndexer','MsMpEng','SecurityHealthService','fontdrvhost','ctfmon','WmiPrvSE','spoolsv','smartscreen')
}

function Test-AuditTyposquatName {
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return $false }
    $n = $Name.ToLowerInvariant() -replace '\.exe$',''
    $legit = Get-AuditSystemProcessNames
    foreach ($l in $legit) {
        $ll = $l.ToLowerInvariant()
        if ($n -eq $ll) { return $false }
        if ([Math]::Abs($n.Length - $ll.Length) -le 1 -and $n.Length -ge 4) {
            $same = 0
            $min = [Math]::Min($n.Length, $ll.Length)
            for ($i = 0; $i -lt $min; $i++) { if ($n[$i] -eq $ll[$i]) { $same++ } }
            if ($same -ge ($min - 1) -and $n -ne $ll) { return $true }
        }
    }
    return $false
}

function Invoke-AuditRuntimeScan {
    $findings = New-Object System.Collections.Generic.List[object]
    Write-AuditProgress -Phase 'Runtime' -Percent 10 -Detail (L 'Processus...' 'Processes...')

    $procs = @()
    try {
        $procs = Get-CimInstance Win32_Process -ErrorAction Stop
    }
    catch {
        try { $procs = Get-Process -ErrorAction Stop | ForEach-Object {
            [pscustomobject]@{ Name = $_.ProcessName; ProcessId = $_.Id; ExecutablePath = $_.Path; ParentProcessId = $null; CommandLine = '' }
        } } catch { return $findings }
    }

    $byId = @{}
    foreach ($p in $procs) { $byId[[int]$p.ProcessId] = $p }

    $officeParents = @('WINWORD','EXCEL','OUTLOOK','POWERPNT','MSACCESS','ONENOTE')
    $i = 0
    foreach ($p in $procs) {
        $i++
        if ($i % 80 -eq 0) { Write-AuditProgress -Phase 'Runtime' -Percent (10 + [int](50 * $i / [Math]::Max(1,$procs.Count))) -Detail $p.Name }

        $name = [string]$p.Name
        $path = [string]$p.ExecutablePath
        $cmd = if ($p.PSObject.Properties.Name -contains 'CommandLine') { [string]$p.CommandLine } else { '' }
        $procId = [int]$p.ProcessId
        $ppid = if ($p.PSObject.Properties.Name -contains 'ParentProcessId') { [int]$p.ParentProcessId } else { 0 }

        if ([string]::IsNullOrWhiteSpace($path) -and $name -match '(?i)System|Idle|Registry') { continue }

        $baseName = ($name -replace '\.exe$','')
        $isSystemName = (Get-AuditSystemProcessNames) -contains $baseName
        $sig = Get-AuditFileSignature -FilePath $path
        $susPath = Test-AuditSuspiciousPath $path

        # System name outside System32
        if ($isSystemName -and $path -and -not ($path -match '(?i)\\windows\\(system32|syswow64)\\') -and -not ($baseName -eq 'explorer' -and $path -match '(?i)\\windows\\explorer\.exe$')) {
            $findings.Add((New-AuditFinding -Category 'Process' -Severity 'Critical' `
                -Title (L "Nom systeme hors System32: $name" "System name outside System32: $name") `
                -Detail $cmd -Path $path -Evidence ("PID $procId") `
                -WhySuspicious (L 'Processus avec un nom Windows classique mais chemin inhabituel (masquerade).' 'Process with a standard Windows name but an unusual path (masquerading).') `
                -Meta @{ ProcessName = $name; Pid = $procId }))
            continue
        }

        if (Test-AuditTyposquatName $name) {
            $findings.Add((New-AuditFinding -Category 'Process' -Severity 'High' `
                -Title (L "Nom proche d'un binaire systeme: $name" "Name close to a system binary: $name") `
                -Detail $cmd -Path $path -Evidence ("PID $procId") `
                -WhySuspicious (L 'Typosquatting possible de nom de processus.' 'Possible process name typosquatting.') `
                -Meta @{ ProcessName = $name; Pid = $procId }))
        }

        if ($susPath) {
            if (Test-AuditAllowed -Path $path -ProcessName $name) {
                # still flag unsigned in temp
                if ($sig.Signed) { continue }
            }
            $sev = if ($sig.Signed) { 'Medium' } else { 'High' }
            $findings.Add((New-AuditFinding -Category 'Process' -Severity $sev `
                -Title (L "Processus depuis emplacement sensible: $name" "Process from a sensitive location: $name") `
                -Detail $cmd -Path $path -Evidence ("PID $procId") `
                -WhySuspicious (L 'Executable lance depuis Temp/AppData/Downloads.' 'Executable started from Temp/AppData/Downloads.') `
                -Meta @{ ProcessName = $name; Pid = $procId }))
        }

        if ($cmd -match '(?i)powershell.*(-enc|encodedcommand|bypass|hidden|noprofile)|downloadstring|invoke-expression|iex\(|frombase64string') {
            $findings.Add((New-AuditFinding -Category 'Process' -Severity 'Critical' `
                -Title (L "PowerShell encode / bypass: $name" "Encoded / bypass PowerShell: $name") `
                -Detail $cmd -Path $path -Evidence ("PID $procId") `
                -WhySuspicious (L 'Ligne de commande PowerShell typique d''attaque.' 'PowerShell command line typical of attacks.') `
                -Meta @{ ProcessName = $name; Pid = $procId }))
        }

        # Parent-child: Office -> shell
        if ($ppid -and $byId.ContainsKey($ppid)) {
            $parent = $byId[$ppid]
            $pname = ([string]$parent.Name) -replace '\.exe$',''
            if ($officeParents -contains $pname.ToUpperInvariant()) {
                if ($baseName -match '(?i)^(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|bitsadmin|certutil)$') {
                    $findings.Add((New-AuditFinding -Category 'Process' -Severity 'Critical' `
                        -Title (L "Office a lance $name" "Office started $name") `
                        -Detail ("Parent={0} ({1}) Child={2}" -f $pname, $ppid, $cmd) `
                        -Path $path -Evidence ("PID $procId parent $ppid") `
                        -WhySuspicious (L 'Parent Office inhabituel - macro / exploitation document possible.' 'Unusual Office parent - possible macro / document exploit.') `
                        -Meta @{ ProcessName = $name; Pid = $procId; Parent = $pname }))
                }
            }
        }
    }

    Write-AuditProgress -Phase 'Runtime' -Percent 70 -Detail (L 'Modules (echantillon)...' 'Modules (sample)...')
    # Sample modules for high-risk processes only (perf)
    $sample = @($findings | Where-Object { $_.Category -eq 'Process' -and $_.Severity -in @('High','Critical') } | Select-Object -First 12)
    foreach ($f in $sample) {
        $spid = 0
        if ($f.Meta -and $f.Meta.Pid) { $spid = [int]$f.Meta.Pid }
        if ($spid -le 0) { continue }
        try {
            $proc = Get-Process -Id $spid -ErrorAction Stop
            foreach ($m in @($proc.Modules | Select-Object -First 40)) {
                $mp = [string]$m.FileName
                if (-not $mp) { continue }
                if ($mp -match '(?i)\\windows\\') { continue }
                $ms = Get-AuditFileSignature -FilePath $mp
                if (-not $ms.Signed -and (Test-AuditSuspiciousPath $mp)) {
                    $findings.Add((New-AuditFinding -Category 'Process' -Severity 'High' `
                        -Title (L "DLL non signee chargee: $($m.ModuleName)" "Unsigned DLL loaded: $($m.ModuleName)") `
                        -Detail ((L 'Dans PID {0} ({1})' 'In PID {0} ({1})') -f $spid, $f.Meta.ProcessName) `
                        -Path $mp -Evidence ("PID $spid") `
                        -WhySuspicious (L 'Module non signe depuis emplacement sensible.' 'Unsigned module from a sensitive location.')))
                }
            }
        }
        catch { }
    }

    Write-AuditProgress -Phase 'Runtime' -Percent 85 -Detail (L 'Comptes locaux...' 'Local accounts...')
    try {
        $admins = Get-LocalGroupMember -Group 'Administrateurs' -ErrorAction SilentlyContinue
        if (-not $admins) { $admins = Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue }
        foreach ($a in @($admins)) {
            $an = [string]$a.Name
            if ($an -match '(?i)\\Administrator$' -or $an -match '(?i)\\Domain Admins' -or $an -match '(?i)NT AUTHORITY') { continue }
            # Flag recently created local users that are admin - best effort
            $findings.Add((New-AuditFinding -Category 'Account' -Severity 'Info' `
                -Title (L "Membre Administrateurs: $an" "Administrators member: $an") `
                -Detail ([string]$a.PrincipalSource) -Evidence $an `
                -WhySuspicious (L 'Inventaire des admins - a valider manuellement.' 'Admin inventory - to be checked manually.')))
        }
        Get-LocalUser -ErrorAction SilentlyContinue | Where-Object { $_.Enabled } | ForEach-Object {
            if ($_.PasswordRequired -eq $false) {
                $findings.Add((New-AuditFinding -Category 'Account' -Severity 'Medium' `
                    -Title (L "Compte sans mot de passe: $($_.Name)" "Account without password: $($_.Name)") `
                    -Evidence $_.Name -WhySuspicious (L 'Compte local actif sans mot de passe requis.' 'Enabled local account with no password required.')))
            }
        }
    }
    catch { }

    Write-AuditProgress -Phase 'Runtime' -Percent 95 -Detail 'Runtime OK'
    return $findings
}
