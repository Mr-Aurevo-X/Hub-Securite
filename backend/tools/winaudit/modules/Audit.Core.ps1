# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Mr-Aurevo-X

#Requires -Version 5.1
# Audit.Core.ps1 - Finding model, scoring, allowlist, signature cache, export

$script:AuditSignatureCache = @{}
$script:AuditAllowPatterns = @()
$script:AuditFindingCounter = 0

# --- Language (fr | en) for every user-visible text -------------------------
# Modules are dot-sourced into the caller's script scope, like the variables above,
# so $script: is shared by all modules and by the API script.
$script:AuditLang = 'fr'
# English text -> French text, filled by L in 'en' mode. Lets code that matches
# finding titles with French regexes (Deduce, Checklist, baseline fingerprints)
# behave the same in both languages.
$script:AuditL10nFr = @{}

function Set-AuditLang {
    param([string]$Lang)
    $v = ([string]$Lang).Trim().ToLowerInvariant()
    $script:AuditLang = if ($v -eq 'en') { 'en' } else { 'fr' }
    if ($null -eq $script:AuditL10nFr) { $script:AuditL10nFr = @{} }
}

function Get-AuditLang {
    if ($script:AuditLang -eq 'en') { return 'en' }
    return 'fr'
}

function L([string]$Fr, [string]$En) {
    if ($script:AuditLang -eq 'en') {
        if ($En -and $Fr -and $null -ne $script:AuditL10nFr -and -not $script:AuditL10nFr.ContainsKey($En)) {
            $script:AuditL10nFr[$En] = $Fr
        }
        return $En
    }
    return $Fr
}

function Get-AuditFrText {
    # French form of a text produced by L (the text itself if unknown / already French).
    param([string]$Text)
    if ($Text -and $null -ne $script:AuditL10nFr -and $script:AuditL10nFr.ContainsKey($Text)) {
        return [string]$script:AuditL10nFr[$Text]
    }
    return $Text
}

function Get-AuditResultLang {
    param($Result)
    $v = ''
    try { $v = [string]$Result.Lang } catch { }
    if ($v -eq 'en') { return 'en' }
    return 'fr'
}

# The allowlist edited in the app is saved with the logs and baselines (user data
# folder), never in the app folder: installed, that folder is under Program Files
# and is replaced by each update. Until one is saved, the shipped list applies.
$script:AuditAllowUserPath = $null

function Set-AuditAllowUserPath {
    param([string]$Path)
    $script:AuditAllowUserPath = $Path
}

function Get-AuditAllowListPath {
    param([string]$Root)
    if ($script:AuditAllowUserPath -and (Test-Path -LiteralPath $script:AuditAllowUserPath)) {
        return $script:AuditAllowUserPath
    }
    return (Join-Path $Root 'lists\audit-allow.txt')
}

function Initialize-AuditCore {
    param([string]$Root)
    $script:AuditRoot = $Root
    $script:AuditSignatureCache = @{}
    $script:AuditFindingCounter = 0
    $script:AuditAllowPatterns = @()
    $allowPath = Get-AuditAllowListPath -Root $Root
    if (Test-Path -LiteralPath $allowPath) {
        Get-Content -LiteralPath $allowPath -Encoding UTF8 -ErrorAction SilentlyContinue |
            Where-Object { $_ -and $_.Trim() -and -not $_.Trim().StartsWith('#') } |
            ForEach-Object { $script:AuditAllowPatterns += $_.Trim() }
    }
}

function New-AuditFinding {
    param(
        [Parameter(Mandatory)][string]$Category,
        [Parameter(Mandatory)][ValidateSet('Info','Low','Medium','High','Critical')]$Severity,
        [Parameter(Mandatory)][string]$Title,
        [string]$Detail = '',
        [string]$Path = '',
        [string]$Evidence = '',
        [string]$WhySuspicious = '',
        [hashtable]$Meta = $null
    )
    $script:AuditFindingCounter++
    [pscustomobject]@{
        Id            = 'F{0:D4}' -f $script:AuditFindingCounter
        Category      = $Category
        Severity      = $Severity
        Title         = $Title
        Detail        = $Detail
        Path          = $Path
        Evidence      = $Evidence
        WhySuspicious = $WhySuspicious
        Meta          = $(if ($Meta) { $Meta } else { @{} })
        Timestamp     = (Get-Date).ToString('o')
    }
}

function Test-AuditAllowed {
    param([string]$Path, [string]$ProcessName = '')
    if ([string]::IsNullOrWhiteSpace($Path) -and [string]::IsNullOrWhiteSpace($ProcessName)) { return $false }
    $p = if ($Path) { $Path } else { '' }
    $n = if ($ProcessName) { $ProcessName } else { '' }
    foreach ($pat in $script:AuditAllowPatterns) {
        if ($pat -match '\|') {
            $parts = $pat -split '\|', 2
            $namePat = $parts[0]
            $pathPat = $parts[1]
            $nameOk = $n -and ($n -like $namePat)
            $pathOk = (-not $pathPat) -or ($p -like $pathPat)
            if ($nameOk -and $pathOk) { return $true }
        }
        else {
            if ($p -and ($p -like $pat)) { return $true }
            if ($n -and ($n -like $pat)) { return $true }
        }
    }
    return $false
}

function Test-AuditSuspiciousPath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    $low = $Path.ToLowerInvariant()
    $markers = @(
        '\temp\', '\tmp\', '\appdata\local\temp\',
        '\downloads\', '\recycle.bin\',
        '\appdata\roaming\', '\appdata\local\',
        '\users\public\'
    )
    foreach ($m in $markers) {
        if ($low.Contains($m)) {
            if ($low.Contains('\microsoft\') -and ($low.Contains('\appdata\local\') -or $low.Contains('\appdata\roaming\'))) {
                # keep flagging unsigned / script cases via caller
            }
            return $true
        }
    }
    if ($low.Contains('\programdata\') -and -not $low.Contains('\microsoft\') -and -not $low.Contains('\package cache\')) {
        return $true
    }
    return $false
}

function Get-AuditFileSignature {
    param([string]$FilePath)
    if ([string]::IsNullOrWhiteSpace($FilePath)) {
        return @{ Signed = $false; Status = 'NoPath'; Publisher = ''; Path = '' }
    }
    $clean = $FilePath.Trim().Trim('"')
    if ($clean -match '([A-Za-z]:\\[^"<>|]+\.(?:exe|dll|sys|scr|com|msi))') {
        $clean = $Matches[1]
    }
    $clean = [Environment]::ExpandEnvironmentVariables($clean)
    if ($script:AuditSignatureCache.ContainsKey($clean)) {
        return $script:AuditSignatureCache[$clean]
    }
    $result = @{ Signed = $false; Status = 'Missing'; Publisher = ''; Path = $clean }
    if (-not (Test-Path -LiteralPath $clean -PathType Leaf)) {
        $script:AuditSignatureCache[$clean] = $result
        return $result
    }
    try {
        $sig = Get-AuthenticodeSignature -FilePath $clean -ErrorAction Stop
        $pub = ''
        if ($sig.SignerCertificate) { $pub = [string]$sig.SignerCertificate.Subject }
        $result = @{
            Signed    = ($sig.Status -eq 'Valid')
            Status    = [string]$sig.Status
            Publisher = $pub
            Path      = $clean
        }
    }
    catch {
        $result = @{ Signed = $false; Status = 'Error'; Publisher = ''; Path = $clean }
    }
    $script:AuditSignatureCache[$clean] = $result
    return $result
}

function Test-AuditMicrosoftPublisher {
    param([string]$Publisher)
    if ([string]::IsNullOrWhiteSpace($Publisher)) { return $false }
    return ($Publisher -match 'O=Microsoft Corporation') -or ($Publisher -match 'CN=Microsoft Windows')
}

function Get-AuditSeverityWeight {
    param([string]$Severity)
    # Per-finding weights (used with caps in Get-AuditScore — uncapped sum hits 0 on noisy scans).
    switch ($Severity) {
        'Critical' { 8 }
        'High'     { 3 }
        'Medium'   { 0.6 }
        'Low'      { 0.08 }
        default    { 0 }
    }
}

function Get-AuditScore {
    param(
        [object[]]$Findings,
        [object[]]$Chains = @()
    )
    # Capped penalties: Low/Medium noise must not floor the score, but Critical/High
    # still dominate. Softened vs Critical*20 (which pinned real PCs at 0 forever).
    $bySev = @{ Critical = 0; High = 0; Medium = 0; Low = 0; Info = 0 }
    foreach ($f in @($Findings)) {
        $sev = [string]$f.Severity
        if ($bySev.ContainsKey($sev)) { $bySev[$sev]++ }
    }
    $penalty = 0.0
    # 1 Critical → −10; 2 → −20; 3 → −30; cap 35.
    $penalty += [Math]::Min(35.0, [double]$bySev.Critical * 10.0)
    $penalty += [Math]::Min(22.0, [double]$bySev.High * 2.0)
    $penalty += [Math]::Min(12.0, [double]$bySev.Medium * 0.2)
    $penalty += [Math]::Min(5.0,  [double]$bySev.Low * 0.03)
    $chainPenalty = 0.0
    foreach ($c in @($Chains)) {
        if ([int]$c.Confidence -ge 70) {
            $chainPenalty += [Math]::Min(5.0, [double]([int]$c.Confidence) / 18.0)
        }
    }
    $penalty += [Math]::Min(8.0, $chainPenalty)
    $score = [int][Math]::Round(100.0 - $penalty)
    if ($score -lt 0) { $score = 0 }
    if ($score -gt 100) { $score = 100 }
    $label = if ($score -ge 85) { 'Sain' }
        elseif ($score -ge 65) { 'Acceptable' }
        elseif ($score -ge 40) { 'Suspect' }
        else { 'Critique' }
    # Severity floors — Critical must dominate the health label.
    if ([int]$bySev.Critical -ge 3) { $label = 'Critique' }
    elseif ([int]$bySev.Critical -ge 1) {
        if ($label -in @('Sain', 'Acceptable')) { $label = 'Suspect' }
    }
    elseif ([int]$bySev.High -ge 5 -and $label -eq 'Sain') { $label = 'Acceptable' }
    [pscustomobject]@{
        Score      = $score
        Label      = $label
        BySeverity = $bySev
        Total      = @($Findings).Count
        Penalty    = [Math]::Round($penalty, 1)
    }
}

function Get-AuditCategoryStats {
    param([object[]]$Findings)
    $map = @{}
    foreach ($f in @($Findings)) {
        $cat = [string]$f.Category
        if (-not $map.ContainsKey($cat)) {
            $map[$cat] = [ordered]@{ Category = $cat; Count = 0; Critical = 0; High = 0; Medium = 0; Low = 0; Info = 0 }
        }
        $map[$cat].Count++
        $sev = [string]$f.Severity
        if ($map[$cat].Contains($sev)) { $map[$cat][$sev]++ }
    }
    @($map.Values) | Sort-Object Count -Descending
}

function Write-AuditProgress {
    param([string]$Phase, [int]$Percent, [string]$Detail = '')
    if (Get-Variable -Name AuditProgressCallback -Scope Global -ErrorAction SilentlyContinue) {
        try { & $Global:AuditProgressCallback $Phase $Percent $Detail } catch { }
    }
}

function Get-AuditGlobalProgressPercent {
    param([string]$Phase, [int]$Percent)
    $phaseWeight = @{
        Persistence = 0
        Runtime     = 14
        Reseau      = 28
        Devices     = 42
        Accounts    = 52
        Traces      = 60
        Surface     = 70
        Deduction   = 88
        Termine     = 100
    }
    if ($Phase -eq 'Termine') { return 100 }
    $base = 0
    if ($phaseWeight.ContainsKey($Phase)) { $base = [int]$phaseWeight[$Phase] }
    $span = 12
    switch ($Phase) {
        'Persistence' { $span = 14 }
        'Runtime'     { $span = 14 }
        'Reseau'      { $span = 14 }
        'Devices'     { $span = 10 }
        'Accounts'    { $span = 8 }
        'Traces'      { $span = 10 }
        'Surface'     { $span = 18 }
        'Deduction'   { $span = 12 }
    }
    $local = [Math]::Max(0, [Math]::Min(100, [int]$Percent))
    $v = $base + [int](($span * $local) / 100.0)
    return [Math]::Max(0, [Math]::Min(99, $v))
}

function Write-AuditScanProgressFile {
    param(
        [Parameter(Mandatory)][string]$Path,
        [int]$Percent = 0,
        [string]$Phase = '',
        [string]$Detail = '',
        [bool]$Done = $false,
        [string]$ErrorMessage = $null
    )
    $obj = [ordered]@{
        percent = [int]$Percent
        phase   = [string]$Phase
        detail  = [string]$Detail
        done    = [bool]$Done
        error   = $ErrorMessage
        updatedAt = (Get-Date).ToString('o')
    }
    $json = ($obj | ConvertTo-Json -Compress)
    try {
        [System.IO.File]::WriteAllText($Path, $json, [System.Text.UTF8Encoding]::new($false))
    } catch { }
}

function Save-AuditAllowList {
    param(
        [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)][string[]]$Patterns
    )
    if ($script:AuditAllowUserPath) {
        $path = $script:AuditAllowUserPath
        $dir = Split-Path -Parent $path
    } else {
        $dir = Join-Path $Root 'lists'
        $path = Join-Path $dir 'audit-allow.txt'
    }
    if (-not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    $header = @(
        '# WinAudit allowlist - un motif par ligne'
        '# Exemples: C:\Program Files\*\*  |  chrome|*\Google\Chrome\*'
        ''
    )
    $body = @($Patterns | ForEach-Object { $_.Trim() } | Where-Object { $_ -and -not $_.StartsWith('#') })
    ($header + $body) | Set-Content -LiteralPath $path -Encoding UTF8
    Initialize-AuditCore -Root $Root
    return $path
}

function Get-AuditAllowListPatterns {
    param([string]$Root)
    $path = Get-AuditAllowListPath -Root $Root
    if (-not (Test-Path -LiteralPath $path)) { return @() }
    return @(
        Get-Content -LiteralPath $path -Encoding UTF8 -ErrorAction SilentlyContinue |
            Where-Object { $_ -and $_.Trim() -and -not $_.Trim().StartsWith('#') } |
            ForEach-Object { $_.Trim() }
    )
}

function Export-AuditPrintReport {
    param(
        [Parameter(Mandatory)][string]$LogsDir,
        [Parameter(Mandatory)]$Result,
        [string]$Stamp = $(Get-Date -Format 'yyyyMMdd_HHmmss')
    )
    if (-not (Test-Path -LiteralPath $LogsDir)) {
        New-Item -ItemType Directory -Path $LogsDir -Force | Out-Null
    }
    $htmlPath = Join-Path $LogsDir ("winaudit-a4-{0}.html" -f $Stamp)
    # The report follows the language of the result it shows (old results = fr).
    $prevLang = Get-AuditLang
    Set-AuditLang (Get-AuditResultLang $Result)
    try {
        $html = Build-AuditPrintHtmlReport -Result $Result
    }
    finally { Set-AuditLang $prevLang }
    Set-Content -LiteralPath $htmlPath -Value $html -Encoding UTF8
    return $htmlPath
}

function Get-AuditReportStrings {
    # Static texts of ui\report-template.html and ui\report-print.html, in the current language.
    # Used as {{t:key}} (HTML-encoded) and as the JS object T (/*__WINAUDIT_I18N__*/).
    [ordered]@{
        reportTitle      = (L 'WinAudit - Rapport' 'WinAudit - Report')
        reportSubtitle   = (L 'Rapport lecture seule - heuristique locale (pas un antivirus)' 'Read-only report - local heuristics (not an antivirus)')
        printTitle       = (L 'WinAudit - Rapport A4' 'WinAudit - A4 report')
        printButton      = (L 'Imprimer / PDF A4' 'Print / A4 PDF')
        printHint        = (L 'Optimise pour format A4' 'Optimized for A4')
        printReport      = (L 'Rapport A4' 'A4 report')
        printReadOnly    = (L 'lecture seule, heuristique locale' 'read-only, local heuristics')
        score            = (L 'Score' 'Score')
        severity         = (L 'Severite' 'Severity')
        categories       = (L 'Categories' 'Categories')
        sinceLastScan    = (L 'Depuis le dernier scan' 'Since the last scan')
        spyChecklist     = (L 'Checklist espionnage' 'Spying checklist')
        chainsDeduced    = (L 'Chaines deduites' 'Deduced chains')
        chainsPriority   = (L 'Chaines prioritaires' 'Priority chains')
        connections      = (L 'Connexions reseau (extrait)' 'Network connections (excerpt)')
        findings         = (L 'Findings' 'Findings')
        topFindings      = (L 'Top findings' 'Top findings')
        baselineDiff     = (L 'Diff baseline' 'Baseline diff')
        colDir           = (L 'Dir.' 'Dir.')
        colProcess       = (L 'Processus' 'Process')
        colLocal         = (L 'Local' 'Local')
        colRemote        = (L 'Distant' 'Remote')
        colEstimate      = (L 'Estimation' 'Estimate')
        colRisk          = (L 'Risque' 'Risk')
        colSeverity      = (L 'Severite' 'Severity')
        colSev           = (L 'Sev.' 'Sev.')
        colCategory      = (L 'Cat.' 'Cat.')
        colTitle         = (L 'Titre' 'Title')
        colPath          = (L 'Chemin' 'Path')
        colProof         = (L 'Chemin / preuve' 'Path / evidence')
        disclaimer       = (L "WinAudit n'est pas un EDR. Les deductions sont heuristiques - verifiez avant toute action manuelle." 'WinAudit is not an EDR. Deductions are heuristic - verify before any manual action.')
        printDisclaimer  = (L "WinAudit n'est pas un antivirus/EDR. Verifiez chaque signal avant toute action manuelle." 'WinAudit is not an antivirus/EDR. Check each signal before any manual action.')
        generatedLocally = (L 'Genere localement' 'Generated locally')
        noCollection     = (L 'aucune collecte Mr-Aurevo-X' 'no collection by Mr-Aurevo-X')
        noCollectionNoUpload = (L 'aucune collecte Mr-Aurevo-X ; aucun envoi de resultats' 'no collection by Mr-Aurevo-X; no results are sent')
        noBaseline       = (L 'Premier scan / pas de baseline.' 'First scan / no baseline.')
        noChecklist      = (L 'Checklist indisponible.' 'Checklist unavailable.')
        noChains         = (L 'Aucune chaine correlee.' 'No correlated chains.')
        noChainsPrint    = (L 'Aucune chaine deduite.' 'No deduced chains.')
        noConnections    = (L 'Aucune connexion.' 'No connections.')
        # Score.Label and Checklist status values are keys (kept in French in the data).
        labels           = [ordered]@{
            Sain       = (L 'Sain' 'Healthy')
            Acceptable = (L 'Acceptable' 'Acceptable')
            Suspect    = (L 'Suspect' 'Suspicious')
            Critique   = (L 'Critique' 'Critical')
        }
        status           = [ordered]@{
            OK        = (L 'OK' 'OK')
            Attention = (L 'Attention' 'Warning')
            Critique  = (L 'Critique' 'Critical')
        }
    }
}

function Expand-AuditReportTemplate {
    param([string]$Template, [string]$Json)
    $t = Get-AuditReportStrings
    $out = $Template.Replace('__WINAUDIT_LANG__', (Get-AuditLang))
    foreach ($k in @($t.Keys)) {
        $v = $t[$k]
        if ($v -is [string]) {
            $out = $out.Replace(('{{t:' + $k + '}}'), [System.Net.WebUtility]::HtmlEncode($v))
        }
    }
    $i18n = ($t | ConvertTo-Json -Depth 4 -Compress) -replace '</', '<\/'
    $out = $out.Replace('/*__WINAUDIT_I18N__*/', $i18n)
    # Data last: scan data must never be scanned for placeholders.
    return $out.Replace('/*__WINAUDIT_DATA__*/', $Json)
}

function Build-AuditPrintHtmlReport {
    param($Result)
    $json = ($Result | ConvertTo-Json -Depth 10 -Compress) -replace '</', '<\/'
    $candidates = @()
    if ($script:AuditRoot) { $candidates += (Join-Path $script:AuditRoot 'ui\report-print.html') }
    if ($Global:WinAuditRoot) { $candidates += (Join-Path $Global:WinAuditRoot 'ui\report-print.html') }
    $candidates += (Join-Path $PSScriptRoot '..\ui\report-print.html')
    $templatePath = $candidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if ($templatePath) {
        $tpl = Get-Content -LiteralPath $templatePath -Raw -Encoding UTF8
        return (Expand-AuditReportTemplate -Template $tpl -Json $json)
    }
    return ("<html lang=""{0}""><body><h1>WinAudit A4</h1><p>{1} Score={2}</p></body></html>" -f (Get-AuditLang), (L 'Template manquant.' 'Template missing.'), $Result.Score.Score)
}

function Export-AuditReport {
    param(
        [Parameter(Mandatory)][string]$LogsDir,
        [Parameter(Mandatory)]$Result,
        [string]$Stamp = $(Get-Date -Format 'yyyyMMdd_HHmmss')
    )
    if (-not (Test-Path -LiteralPath $LogsDir)) {
        New-Item -ItemType Directory -Path $LogsDir -Force | Out-Null
    }
    $base = Join-Path $LogsDir ("winaudit-{0}" -f $Stamp)
    $jsonPath = "$base.json"
    $txtPath  = "$base.txt"
    $htmlPath = "$base.html"

    $Result | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $jsonPath -Encoding UTF8

    # The report follows the language of the result it shows (old results = fr).
    $prevLang = Get-AuditLang
    Set-AuditLang (Get-AuditResultLang $Result)
    try {
        $txt = Build-AuditTextReport -Result $Result
        $html = Build-AuditHtmlReport -Result $Result
    }
    finally { Set-AuditLang $prevLang }
    $txt | Set-Content -LiteralPath $txtPath -Encoding UTF8
    Set-Content -LiteralPath $htmlPath -Value $html -Encoding UTF8

    # Chart.js is referenced as vendor/chart.umd.min.js from the HTML file location (logs/).
    $chartSrc = $null
    if ($script:AuditRoot) { $chartSrc = Join-Path $script:AuditRoot 'ui\vendor\chart.umd.min.js' }
    if (-not $chartSrc -or -not (Test-Path -LiteralPath $chartSrc)) {
        $chartSrc = Join-Path $PSScriptRoot '..\ui\vendor\chart.umd.min.js'
    }
    if (Test-Path -LiteralPath $chartSrc) {
        $vendorDir = Join-Path $LogsDir 'vendor'
        if (-not (Test-Path -LiteralPath $vendorDir)) {
            New-Item -ItemType Directory -Path $vendorDir -Force | Out-Null
        }
        Copy-Item -LiteralPath $chartSrc -Destination (Join-Path $vendorDir 'chart.umd.min.js') -Force
    }

    [pscustomobject]@{ Json = $jsonPath; Txt = $txtPath; Html = $htmlPath }
}

function Build-AuditTextReport {
    param($Result)
    $rs = Get-AuditReportStrings
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine((L 'WinAudit Pro - Rapport (lecture seule)' 'WinAudit Pro - Report (read-only)'))
    [void]$sb.AppendLine(("Date: {0}" -f $Result.GeneratedAt))
    $scoreLabel = [string]$Result.Score.Label
    if ($rs.labels.Contains($scoreLabel)) { $scoreLabel = $rs.labels[$scoreLabel] }
    [void]$sb.AppendLine(("Score: {0}/100 ({1})" -f $Result.Score.Score, $scoreLabel))
    [void]$sb.AppendLine(((L 'Findings: {0} | Chaines: {1} | Connexions: {2}' 'Findings: {0} | Chains: {1} | Connections: {2}') -f @($Result.Findings).Count, @($Result.Chains).Count, @($Result.Connections).Count))
    if ($Result.Diff) {
        [void]$sb.AppendLine(("Diff: {0}" -f $Result.Diff.Summary))
    }
    if ($Result.Checklist) {
        [void]$sb.AppendLine('')
        [void]$sb.AppendLine((L '=== CHECKLIST ESPIONNAGE ===' '=== SPYING CHECKLIST ==='))
        [void]$sb.AppendLine($Result.Checklist.Verdict)
        foreach ($it in @($Result.Checklist.Items)) {
            $st = [string]$it.Status
            if ($rs.status.Contains($st)) { $st = $rs.status[$st] }
            [void]$sb.AppendLine(("[{0}] {1} - {2}" -f $st, $it.Question, $it.Detail))
        }
    }
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine((L '=== CONNEXIONS (suspectes / resume) ===' '=== CONNECTIONS (suspicious / summary) ==='))
    $connShow = @($Result.Connections) | Where-Object { $_.Risk -in @('Medium','High','Critical') } | Select-Object -First 40
    if (-not $connShow.Count) { $connShow = @($Result.Connections) | Select-Object -First 20 }
    foreach ($c in $connShow) {
        $remote = if ($c.Direction -eq 'Listen') { '-' } else { "{0}:{1}" -f $c.RemoteAddress, $c.RemotePort }
        [void]$sb.AppendLine(("[{0}] {1} {2} local={3}:{4} remote={5} est={6}" -f $c.Risk, $c.Direction, $c.ProcessName, $c.LocalAddress, $c.LocalPort, $remote, $c.Estimate))
    }
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine((L '=== CHAINES ===' '=== CHAINS ==='))
    foreach ($c in @($Result.Chains)) {
        [void]$sb.AppendLine(((L '[{0}] {1} (confiance {2}%)' '[{0}] {1} (confidence {2}%)') -f $c.Severity, $c.Title, $c.Confidence))
        [void]$sb.AppendLine(("  {0}" -f $c.Narrative))
        foreach ($h in @($c.InvestigateHints)) { [void]$sb.AppendLine(("  -> {0}" -f $h)) }
        [void]$sb.AppendLine('')
    }
    [void]$sb.AppendLine('=== FINDINGS ===')
    $sorted = @($Result.Findings) | Sort-Object @{
        Expression = {
            switch ($_.Severity) { 'Critical' { 0 } 'High' { 1 } 'Medium' { 2 } 'Low' { 3 } default { 4 } }
        }
    }, Category
    foreach ($f in $sorted) {
        [void]$sb.AppendLine(("[{0}][{1}] {2} - {3}" -f $f.Severity, $f.Category, $f.Id, $f.Title))
        if ($f.Path) { [void]$sb.AppendLine(("  Path: {0}" -f $f.Path)) }
        $hash = $null
        try {
            if ($f.Meta -and $f.Meta.Sha256) { $hash = $f.Meta.Sha256 }
            elseif ($f.Sha256) { $hash = $f.Sha256 }
        } catch { }
        if ($hash) { [void]$sb.AppendLine(("  SHA256: {0}" -f $hash)) }
        if ($f.Detail) { [void]$sb.AppendLine(("  {0}" -f $f.Detail)) }
        if ($f.WhySuspicious) { [void]$sb.AppendLine(((L '  Pourquoi: {0}' '  Why: {0}') -f $f.WhySuspicious)) }
        [void]$sb.AppendLine('')
    }
    return $sb.ToString()
}

function Build-AuditHtmlReport {
    param($Result)
    $json = ($Result | ConvertTo-Json -Depth 10 -Compress) -replace '</', '<\/'
    $candidates = @()
    if ($script:AuditRoot) { $candidates += (Join-Path $script:AuditRoot 'ui\report-template.html') }
    if ($Global:WinAuditRoot) { $candidates += (Join-Path $Global:WinAuditRoot 'ui\report-template.html') }
    $candidates += (Join-Path $PSScriptRoot '..\ui\report-template.html')
    $templatePath = $candidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if ($templatePath) {
        $tpl = Get-Content -LiteralPath $templatePath -Raw -Encoding UTF8
        return (Expand-AuditReportTemplate -Template $tpl -Json $json)
    }
    return ("<html lang=""{0}""><body><h1>WinAudit</h1><p>{1} Score={2}</p></body></html>" -f (Get-AuditLang), (L 'Template manquant.' 'Template missing.'), $Result.Score.Score)
}

