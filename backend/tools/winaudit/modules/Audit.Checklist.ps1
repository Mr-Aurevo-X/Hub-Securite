# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Mr-Aurevo-X

#Requires -Version 5.1
# Audit.Checklist.ps1 - Checklist anti-espionnage (lecture seule)

function New-AuditCheckItem {
    param(
        [string]$Id,
        [string]$Question,
        [ValidateSet('OK','Attention','Critique')]$Status,
        [string]$Detail = ''
    )
    [pscustomobject]@{
        Id       = $Id
        Question = $Question
        Status   = $Status
        Detail   = $Detail
    }
}

function Invoke-AuditSpyChecklist {
    param(
        [object[]]$Findings,
        [object[]]$Connections = @(),
        [object[]]$Chains = @()
    )
    $list = @($Findings)
    $conns = @($Connections)
    $items = New-Object System.Collections.Generic.List[object]

    # 1 Remote access
    $ra = @($list | Where-Object { $_.Category -eq 'Surveillance' -and (Get-AuditFrText $_.Title) -match '(?i)acces distant|remote-access|AnyDesk|TeamViewer|VNC|RustDesk' })
    if ($ra.Count -eq 0) {
        $items.Add((New-AuditCheckItem -Id 'remote' -Question (L 'Outils de prise de controle a distance ?' 'Remote control tools?') -Status 'OK' -Detail (L 'Aucun outil remote-access detecte.' 'No remote-access tool detected.')))
    }
    else {
        $names = ($ra | ForEach-Object { $_.Title } | Select-Object -First 3) -join ' | '
        $st = if ($ra | Where-Object Severity -in @('High','Critical')) { 'Critique' } else { 'Attention' }
        $items.Add((New-AuditCheckItem -Id 'remote' -Question (L 'Outils de prise de controle a distance ?' 'Remote control tools?') -Status $st -Detail $names))
    }

    # 2 RDP
    $rdp = @($list | Where-Object { (Get-AuditFrText $_.Title) -match '(?i)RDP|Bureau a distance' })
    if ($rdp.Count -eq 0) {
        $items.Add((New-AuditCheckItem -Id 'rdp' -Question (L 'Bureau a distance (RDP) ouvert ?' 'Remote Desktop (RDP) open?') -Status 'OK' -Detail (L 'RDP non signale comme actif.' 'RDP not reported as enabled.')))
    }
    else {
        $st = if ($rdp | Where-Object Severity -in @('High','Critical')) { 'Critique' } else { 'Attention' }
        $items.Add((New-AuditCheckItem -Id 'rdp' -Question (L 'Bureau a distance (RDP) ouvert ?' 'Remote Desktop (RDP) open?') -Status $st -Detail ($rdp[0].Detail)))
    }

    # 3 Proxy / Hosts
    $divert = @($list | Where-Object { $_.Category -in @('Hosts','Proxy') })
    if ($divert.Count -eq 0) {
        $items.Add((New-AuditCheckItem -Id 'divert' -Question (L 'Trafic web detourne (hosts / proxy) ?' 'Web traffic diverted (hosts / proxy)?') -Status 'OK' -Detail (L 'Pas de modification hosts/proxy suspecte.' 'No suspicious hosts/proxy change.')))
    }
    else {
        $st = if ($divert | Where-Object Severity -in @('High','Critical')) { 'Critique' } else { 'Attention' }
        $items.Add((New-AuditCheckItem -Id 'divert' -Question (L 'Trafic web detourne (hosts / proxy) ?' 'Web traffic diverted (hosts / proxy)?') -Status $st -Detail ((L '{0} signal(s)' '{0} signal(s)') -f $divert.Count)))
    }

    # 4 Listen all interfaces
    $listen = @($list | Where-Object { (Get-AuditFrText $_.Title) -match '(?i)Ecoute toutes interfaces|emplacement sensible' -and $_.Category -in @('Surveillance','Network') })
    $listenSus = @($conns | Where-Object { $_.Direction -eq 'Listen' -and $_.Risk -in @('Medium','High','Critical') })
    if ($listen.Count -eq 0 -and $listenSus.Count -eq 0) {
        $items.Add((New-AuditCheckItem -Id 'listen' -Question (L 'Ports en ecoute inhabituels ?' 'Unusual listening ports?') -Status 'OK' -Detail (L 'Pas d''ecoute marquee suspecte.' 'No listener flagged as suspicious.')))
    }
    else {
        $items.Add((New-AuditCheckItem -Id 'listen' -Question (L 'Ports en ecoute inhabituels ?' 'Unusual listening ports?') -Status 'Attention' -Detail ((L 'Findings={0}, connexions risque={1}' 'Findings={0}, risky connections={1}') -f $listen.Count, $listenSus.Count)))
    }

    # 5 Temp/AppData + network
    $implant = @($Chains | Where-Object { (Get-AuditFrText $_.Title) -match '(?i)Implant|Temp|AppData' })
    $tempNet = @($list | Where-Object { $_.Category -eq 'Network' -and (Test-AuditSuspiciousPath $_.Path) -and $_.Severity -in @('High','Critical') })
    if ($implant.Count -eq 0 -and $tempNet.Count -eq 0) {
        $items.Add((New-AuditCheckItem -Id 'tempnet' -Question (L 'Executable sensible + connexion reseau ?' 'Sensitive executable + network connection?') -Status 'OK' -Detail (L 'Pas de combo Temp/AppData + reseau critique.' 'No critical Temp/AppData + network combination.')))
    }
    else {
        $items.Add((New-AuditCheckItem -Id 'tempnet' -Question (L 'Executable sensible + connexion reseau ?' 'Sensitive executable + network connection?') -Status 'Critique' -Detail ((L 'Chaines={0}, findings={1}' 'Chains={0}, findings={1}') -f $implant.Count, $tempNet.Count)))
    }

    # 6 Defender exclusions
    $excl = @($list | Where-Object { $_.Category -eq 'Defender' -and (Get-AuditFrText $_.Title) -match 'exclusion' })
    if ($excl.Count -eq 0) {
        $items.Add((New-AuditCheckItem -Id 'defender' -Question (L 'Exclusions Windows Defender douteuses ?' 'Questionable Windows Defender exclusions?') -Status 'OK' -Detail (L 'Aucune exclusion signalee.' 'No exclusion reported.')))
    }
    else {
        $st = if ($excl | Where-Object Severity -eq 'Critical') { 'Critique' } else { 'Attention' }
        $items.Add((New-AuditCheckItem -Id 'defender' -Question (L 'Exclusions Windows Defender douteuses ?' 'Questionable Windows Defender exclusions?') -Status $st -Detail ((L '{0} exclusion(s)' '{0} exclusion(s)') -f $excl.Count)))
    }

    # 7 WMI
    $wmi = @($list | Where-Object { $_.Category -eq 'WMI' })
    if ($wmi.Count -eq 0) {
        $items.Add((New-AuditCheckItem -Id 'wmi' -Question (L 'Persistence WMI furtive ?' 'Stealthy WMI persistence?') -Status 'OK' -Detail (L 'Pas d''abonnement WMI suspect.' 'No suspicious WMI subscription.')))
    }
    else {
        $st = if ($wmi | Where-Object Severity -in @('High','Critical')) { 'Critique' } else { 'Attention' }
        $items.Add((New-AuditCheckItem -Id 'wmi' -Question (L 'Persistence WMI furtive ?' 'Stealthy WMI persistence?') -Status $st -Detail ((L '{0} finding(s) WMI' '{0} WMI finding(s)') -f $wmi.Count)))
    }

    # 8 IFEO / AppInit
    $ifeo = @($list | Where-Object { $_.Category -eq 'IFEO' })
    if ($ifeo.Count -eq 0) {
        $items.Add((New-AuditCheckItem -Id 'ifeo' -Question (L 'Hijack IFEO / AppInit_DLLs ?' 'IFEO / AppInit_DLLs hijack?') -Status 'OK' -Detail (L 'Pas de debugger IFEO / AppInit detecte.' 'No IFEO debugger / AppInit DLL detected.')))
    }
    else {
        $items.Add((New-AuditCheckItem -Id 'ifeo' -Question (L 'Hijack IFEO / AppInit_DLLs ?' 'IFEO / AppInit_DLLs hijack?') -Status 'Critique' -Detail ((L '{0} finding(s)' '{0} finding(s)') -f $ifeo.Count)))
    }

    $ok = [int](@($items | Where-Object { $_.Status -eq 'OK' }).Count)
    $att = [int](@($items | Where-Object { $_.Status -eq 'Attention' }).Count)
    $cri = [int](@($items | Where-Object { $_.Status -eq 'Critique' }).Count)
    $verdict = if ($cri -gt 0) { L 'Risque eleve - investiguer les points Critiques.' 'High risk - investigate the Critical items.' }
        elseif ($att -gt 0) { L 'Points d''attention - verifier les elements marques.' 'Points of attention - check the flagged items.' }
        else { L 'Aucun signal fort d''espionnage sur les checks automatiques.' 'No strong spying signal from the automatic checks.' }

    # Note: @($Generic.List) inside [pscustomobject] throws ArgumentException on PS 5.1
    [pscustomobject]@{
        Items     = $items.ToArray()
        Ok        = $ok
        Attention = $att
        Critique  = $cri
        Verdict   = $verdict
    }
}
