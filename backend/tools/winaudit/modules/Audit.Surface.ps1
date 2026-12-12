# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Mr-Aurevo-X

#Requires -Version 5.1
# Audit.Surface.ps1 - Defender, certs, software, browsers, shadow, events, disk

function Invoke-AuditSurfaceScan {
    $findings = New-Object System.Collections.Generic.List[object]

    Write-AuditProgress -Phase 'Surface' -Percent 8 -Detail 'Windows Defender...'
    try {
        $mp = Get-MpPreference -ErrorAction SilentlyContinue
        $status = Get-MpComputerStatus -ErrorAction SilentlyContinue
        if ($status -and $status.RealTimeProtectionEnabled -eq $false) {
            $findings.Add((New-AuditFinding -Category 'Defender' -Severity 'Critical' `
                -Title (L 'Protection en temps reel desactivee' 'Real-time protection disabled') `
                -Evidence 'RealTimeProtectionEnabled=False' `
                -WhySuspicious (L 'Defender realtime off - machine moins protegee.' 'Defender real-time protection off - machine less protected.')))
        }
        if ($status -and $status.AntivirusEnabled -eq $false) {
            $findings.Add((New-AuditFinding -Category 'Defender' -Severity 'Critical' `
                -Title (L 'Antivirus desactive' 'Antivirus disabled') `
                -Evidence 'AntivirusEnabled=False' `
                -WhySuspicious (L 'Moteur antivirus inactif.' 'Antivirus engine inactive.')))
        }
        if ($mp) {
            foreach ($x in @($mp.ExclusionPath)) {
                if (-not $x) { continue }
                $sev = if (Test-AuditSuspiciousPath $x) { 'Critical' } else { 'Medium' }
                $findings.Add((New-AuditFinding -Category 'Defender' -Severity $sev `
                    -Title (L "Exclusion Defender (chemin): $x" "Defender exclusion (path): $x") `
                    -Path $x -Evidence 'ExclusionPath' `
                    -WhySuspicious (L 'Dossier exclus du scan - utile aux malware s''ils controlent les exclusions.' 'Folder excluded from scanning - useful to malware if it controls the exclusions.')))
            }
            foreach ($x in @($mp.ExclusionProcess)) {
                if (-not $x) { continue }
                $findings.Add((New-AuditFinding -Category 'Defender' -Severity 'High' `
                    -Title (L "Exclusion Defender (process): $x" "Defender exclusion (process): $x") `
                    -Detail $x -Evidence 'ExclusionProcess' `
                    -WhySuspicious (L 'Processus exclus de Defender.' 'Process excluded from Defender.')))
            }
            foreach ($x in @($mp.ExclusionExtension)) {
                if (-not $x) { continue }
                if ($x -match '(?i)exe|dll|ps1|js|vbs|bat|cmd|scr') {
                    $findings.Add((New-AuditFinding -Category 'Defender' -Severity 'Critical' `
                        -Title (L "Exclusion Defender (ext): $x" "Defender exclusion (extension): $x") `
                        -Evidence 'ExclusionExtension' `
                        -WhySuspicious (L 'Extension dangereuse exclue du scan.' 'Dangerous extension excluded from scanning.')))
                }
            }
        }
    }
    catch { }

    Write-AuditProgress -Phase 'Surface' -Percent 25 -Detail (L 'Certificats racine (echantillon)...' 'Root certificates (sample)...')
    try {
        $roots = Get-ChildItem Cert:\LocalMachine\Root -ErrorAction SilentlyContinue
        $infoCount = 0
        foreach ($c in @($roots)) {
            $subj = [string]$c.Subject
            $simple = try { $c.GetNameInfo('SimpleName', $false) } catch { $subj }
            if ($c.NotAfter -lt (Get-Date)) {
                $findings.Add((New-AuditFinding -Category 'Certificate' -Severity 'Medium' `
                    -Title (L "Certificat racine expire: $simple" "Expired root certificate: $simple") `
                    -Detail $subj -Evidence $c.Thumbprint `
                    -WhySuspicious (L 'Certificat racine expire encore present.' 'Expired root certificate still present.')))
                continue
            }
            if ($subj -match '(?i)Microsoft|VeriSign|DigiCert|GlobalSign|Google|Amazon|USERTrust|ISRG|Comodo|Sectigo|Baltimore|GTE|Thawte|Entrust|IdenTrust|Starfield|Go Daddy|Apple|Certum|Symantec|GeoTrust|AffirmTrust|Cybertrust|SecureTrust') { continue }
            if ($infoCount -ge 12) { continue }
            $infoCount++
            $findings.Add((New-AuditFinding -Category 'Certificate' -Severity 'Info' `
                -Title (L "Certificat racine tiers: $simple" "Third-party root certificate: $simple") `
                -Detail $subj -Evidence $c.Thumbprint `
                -WhySuspicious (L 'Inventaire - verifier si editeur attendu.' 'Inventory - check whether the issuer is expected.')))
        }
    }
    catch { }

    Write-AuditProgress -Phase 'Surface' -Percent 40 -Detail (L 'Logiciels recents...' 'Recent software...')
    try {
        $uninstall = @(
            'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
            'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
            'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*'
        )
        $cutoff = (Get-Date).AddDays(-14)
        foreach ($pattern in $uninstall) {
            Get-ItemProperty $pattern -ErrorAction SilentlyContinue | ForEach-Object {
                $name = [string]$_.DisplayName
                if (-not $name) { return }
                $dateRaw = [string]$_.InstallDate
                $dt = $null
                if ($dateRaw -match '^\d{8}$') {
                    try { $dt = [datetime]::ParseExact($dateRaw, 'yyyyMMdd', $null) } catch { }
                }
                $loc = [string]$_.InstallLocation
                if ($dt -and $dt -gt $cutoff) {
                    $sev = 'Info'
                    if (Test-AuditSuspiciousPath $loc) { $sev = 'Medium' }
                    $findings.Add((New-AuditFinding -Category 'Software' -Severity $sev `
                        -Title (L "Install recent: $name" "Recent install: $name") `
                        -Detail ("InstallDate={0} Publisher={1}" -f $dateRaw, $_.Publisher) `
                        -Path $loc -Evidence $name `
                        -WhySuspicious (L 'Logiciel installe dans les 14 derniers jours.' 'Software installed in the last 14 days.')))
                }
            }
        }
    }
    catch { }

    Write-AuditProgress -Phase 'Surface' -Percent 55 -Detail (L 'Extensions navigateur...' 'Browser extensions...')
    $browserExtRoots = @(
        @{ Name = 'Chrome'; Path = "$env:LOCALAPPDATA\Google\Chrome\User Data\Default\Extensions" },
        @{ Name = 'Edge'; Path = "$env:LOCALAPPDATA\Microsoft\Edge\User Data\Default\Extensions" },
        @{ Name = 'Firefox'; Path = "$env:APPDATA\Mozilla\Firefox\Profiles" }
    )
    foreach ($b in $browserExtRoots) {
        if (-not (Test-Path -LiteralPath $b.Path)) { continue }
        if ($b.Name -eq 'Firefox') {
            Get-ChildItem -LiteralPath $b.Path -Directory -ErrorAction SilentlyContinue | ForEach-Object {
                $extDir = Join-Path $_.FullName 'extensions'
                if (Test-Path -LiteralPath $extDir) {
                    $count = @(Get-ChildItem -LiteralPath $extDir -ErrorAction SilentlyContinue).Count
                    if ($count -gt 0) {
                        $findings.Add((New-AuditFinding -Category 'Browser' -Severity 'Info' `
                            -Title "Firefox extensions ($count) - $($_.Name)" `
                            -Path $extDir -Evidence $b.Name `
                            -WhySuspicious (L 'Inventaire extensions - verifier manuellement les add-ons inconnus.' 'Extension inventory - manually check unknown add-ons.')))
                    }
                }
            }
            continue
        }
        Get-ChildItem -LiteralPath $b.Path -Directory -ErrorAction SilentlyContinue | ForEach-Object {
            $id = $_.Name
            # Chromium extension IDs are 32 chars
            $sev = 'Info'
            $manifest = Get-ChildItem -LiteralPath $_.FullName -Filter manifest.json -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
            $detail = $id
            if ($manifest) {
                try {
                    $json = Get-Content -LiteralPath $manifest.FullName -Raw -ErrorAction Stop | ConvertFrom-Json
                    $detail = [string]$json.name
                    if ($json.permissions -match 'webRequest|tabs|<all_urls>|cookies') { $sev = 'Low' }
                }
                catch { }
            }
            $findings.Add((New-AuditFinding -Category 'Browser' -Severity $sev `
                -Title "$($b.Name) extension: $detail" `
                -Detail $id -Path $_.FullName -Evidence $b.Name `
                -WhySuspicious (L 'Extension navigateur presente - controler la legitimite.' 'Browser extension present - check its legitimacy.')))
        }
    }

    Write-AuditProgress -Phase 'Surface' -Percent 70 -Detail (L 'Copies d''ombre...' 'Shadow copies...')
    try {
        $shadows = @(Get-CimInstance Win32_ShadowCopy -ErrorAction SilentlyContinue)
        if ($shadows.Count -eq 0) {
            $findings.Add((New-AuditFinding -Category 'Hygiene' -Severity 'Medium' `
                -Title (L 'Aucune copie d''ombre (VSS) detectee' 'No shadow copy (VSS) detected') `
                -Evidence 'Win32_ShadowCopy' `
                -WhySuspicious (L 'Pas de shadow copy - restauration / forensics limites (peut etre normal).' 'No shadow copy - limited restore / forensics (may be normal).')))
        }
    }
    catch {
        $findings.Add((New-AuditFinding -Category 'Hygiene' -Severity 'Info' `
            -Title (L 'Impossible de lister les shadow copies' 'Cannot list shadow copies') `
            -WhySuspicious (L 'Acces VSS refuse ou indisponible.' 'VSS access denied or unavailable.')))
    }

    Write-AuditProgress -Phase 'Surface' -Percent 80 -Detail (L 'Journaux d''evenements (echantillon)...' 'Event logs (sample)...')
    $since = (Get-Date).AddDays(-3)
    try {
        # New service installs
        Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7045; StartTime = $since } -MaxEvents 25 -ErrorAction SilentlyContinue |
            ForEach-Object {
                $msg = $_.Message
                $findings.Add((New-AuditFinding -Category 'EventLog' -Severity 'Medium' `
                    -Title (L 'Nouveau service installe (7045)' 'New service installed (7045)') `
                    -Detail ($msg.Substring(0, [Math]::Min(300, $msg.Length))) `
                    -Evidence $_.TimeCreated.ToString('o') `
                    -WhySuspicious (L 'Installation de service recente - verifier le binaire.' 'Recent service installation - check the binary.')))
            }
    }
    catch { }
    try {
        Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104; StartTime = $since } -MaxEvents 15 -ErrorAction SilentlyContinue |
            ForEach-Object {
                $msg = $_.Message
                if ($msg -match '(?i)bypass|frombase64|downloadstring|invoke-expression|-enc|encodedcommand|hidden') {
                    $findings.Add((New-AuditFinding -Category 'EventLog' -Severity 'High' `
                        -Title (L 'ScriptBlock PowerShell suspect (4104)' 'Suspicious PowerShell ScriptBlock (4104)') `
                        -Detail ($msg.Substring(0, [Math]::Min(400, $msg.Length))) `
                        -Evidence $_.TimeCreated.ToString('o') `
                        -WhySuspicious (L 'Journal PowerShell avec motifs d''attaque.' 'PowerShell log with attack patterns.')))
                }
            }
    }
    catch { }

    Write-AuditProgress -Phase 'Surface' -Percent 88 -Detail (L 'Zones disque sensibles...' 'Disk hotspots...')
    $roots = @(
        $env:TEMP,
        "$env:LOCALAPPDATA\Temp",
        "$env:USERPROFILE\Downloads",
        "$env:APPDATA",
        "$env:LOCALAPPDATA",
        "$env:ProgramData"
    ) | Select-Object -Unique
    $exts = @('*.exe','*.dll','*.ps1','*.vbs','*.js','*.bat','*.cmd','*.scr','*.hta')
    $cutoffFile = (Get-Date).AddDays(-7)
    $deadline = (Get-Date).AddSeconds(35)
    foreach ($root in $roots) {
        if ((Get-Date) -gt $deadline) { break }
        if (-not (Test-Path -LiteralPath $root)) { continue }
        # limit depth via -Depth where available (PS5.1 has -Depth on Get-ChildItem in newer builds)
        foreach ($ext in $exts) {
            if ((Get-Date) -gt $deadline) { break }
            try {
                Get-ChildItem -LiteralPath $root -Filter $ext -File -Recurse -Force -ErrorAction SilentlyContinue |
                    Where-Object { $_.LastWriteTime -gt $cutoffFile } |
                    Select-Object -First 25 |
                    ForEach-Object {
                        if (Test-AuditAllowed -Path $_.FullName) {
                            $sig = Get-AuditFileSignature $_.FullName
                            if ($sig.Signed) { return }
                        }
                        $sev = 'Low'
                        if ($_.Extension -match '(?i)\.(exe|scr|dll)$' -and (Test-AuditSuspiciousPath $_.FullName)) { $sev = 'Medium' }
                        if ($_.DirectoryName -match '(?i)\\Temp\\') { $sev = 'Medium' }
                        $findings.Add((New-AuditFinding -Category 'Disk' -Severity $sev `
                            -Title (L "Fichier recent: $($_.Name)" "Recent file: $($_.Name)") `
                            -Detail ("Size={0} Modified={1}" -f $_.Length, $_.LastWriteTime) `
                            -Path $_.FullName -Evidence $_.FullName `
                            -WhySuspicious (L 'Artefact executable/script recent dans zone a risque.' 'Recent executable/script artifact in a risky location.')))
                    }
            }
            catch { }
        }
    }

    Write-AuditProgress -Phase 'Surface' -Percent 95 -Detail (L 'Controle des binaires critiques...' 'Spot-check of critical binaries...')
    $criticalBins = @(
        "$env:SystemRoot\System32\cmd.exe",
        "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe",
        "$env:SystemRoot\explorer.exe",
        "$env:SystemRoot\System32\lsass.exe",
        "$env:SystemRoot\System32\services.exe",
        "$env:SystemRoot\System32\csrss.exe",
        "$env:SystemRoot\System32\svchost.exe"
    )
    foreach ($b in $criticalBins) {
        $sig = Get-AuditFileSignature -FilePath $b
        if (-not (Test-Path -LiteralPath $b)) {
            $findings.Add((New-AuditFinding -Category 'Hygiene' -Severity 'Critical' `
                -Title (L "Binaire systeme manquant: $(Split-Path $b -Leaf)" "Missing system binary: $(Split-Path $b -Leaf)") `
                -Path $b -WhySuspicious (L 'Fichier systeme attendu introuvable.' 'Expected system file not found.')))
            continue
        }
        if (-not $sig.Signed) {
            $findings.Add((New-AuditFinding -Category 'Hygiene' -Severity 'Critical' `
                -Title (L "Binaire systeme non signe: $(Split-Path $b -Leaf)" "Unsigned system binary: $(Split-Path $b -Leaf)") `
                -Path $b -Detail $sig.Status `
                -WhySuspicious (L 'Signature Authenticode absente/invalide sur binaire critique.' 'Missing/invalid Authenticode signature on a critical binary.')))
        }
        elseif (-not (Test-AuditMicrosoftPublisher $sig.Publisher)) {
            $findings.Add((New-AuditFinding -Category 'Hygiene' -Severity 'Critical' `
                -Title (L "Binaire systeme editeur inattendu: $(Split-Path $b -Leaf)" "System binary with unexpected publisher: $(Split-Path $b -Leaf)") `
                -Path $b -Detail $sig.Publisher `
                -WhySuspicious (L 'Editeur non Microsoft sur fichier systeme.' 'Non-Microsoft publisher on a system file.')))
        }
    }

    Write-AuditProgress -Phase 'Surface' -Percent 98 -Detail 'Surface OK'
    return $findings
}
