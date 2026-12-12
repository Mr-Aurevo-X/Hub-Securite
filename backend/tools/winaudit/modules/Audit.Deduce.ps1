# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Mr-Aurevo-X

#Requires -Version 5.1
# Audit.Deduce.ps1 - Corrélation findings -> chaînes + narratives

function New-AuditChain {
    param(
        [string]$Title,
        [ValidateSet('Info','Low','Medium','High','Critical')]$Severity,
        [int]$Confidence,
        [string]$Narrative,
        [string[]]$FindingIds,
        [string[]]$InvestigateHints = @()
    )
    [pscustomobject]@{
        Id               = [guid]::NewGuid().ToString('N').Substring(0, 8)
        Title            = $Title
        Severity         = $Severity
        Confidence       = [Math]::Max(0, [Math]::Min(100, $Confidence))
        Narrative        = $Narrative
        FindingIds       = @($FindingIds)
        InvestigateHints = @($InvestigateHints)
    }
}

function Get-AuditNormalizedPathKey {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return '' }
    $p = $Path.Trim().Trim('"').ToLowerInvariant()
    if ($p -match '([a-z]:\\[^"<>|]+\.(?:exe|dll|sys|scr|com|ps1|vbs|js|bat|cmd|msi))') {
        return $Matches[1]
    }
    return $p
}

function Invoke-AuditDeduce {
    param([object[]]$Findings)
    $chains = New-Object System.Collections.Generic.List[object]
    $list = @($Findings)
    if ($list.Count -eq 0) { return @() }

    # Index by path key
    $byPath = @{}
    foreach ($f in $list) {
        $key = Get-AuditNormalizedPathKey $f.Path
        if (-not $key) { continue }
        if (-not $byPath.ContainsKey($key)) { $byPath[$key] = @() }
        $byPath[$key] += $f
    }

    # Multi-persistence same binary
    foreach ($key in @($byPath.Keys)) {
        $group = @($byPath[$key])
        $persistCats = @($group | Where-Object { $_.Category -in @('Startup','ScheduledTask','Service','WMI','BITS','COM','Shell','IFEO','Winlogon') })
        if ($persistCats.Count -ge 2) {
            $ids = @($persistCats | ForEach-Object { $_.Id })
            $cats = (@($persistCats | ForEach-Object { $_.Category }) | Select-Object -Unique) -join ', '
            $sev = if ($persistCats | Where-Object { $_.Severity -eq 'Critical' }) { 'Critical' }
                elseif ($persistCats | Where-Object { $_.Severity -eq 'High' }) { 'High' }
                else { 'Medium' }
            $chains.Add((New-AuditChain `
                -Title (L "Persistence multi-vecteur" "Multi-vector persistence") `
                -Severity $sev `
                -Confidence 82 `
                -Narrative (L "Le meme binaire apparait dans plusieurs mecanismes de demarrage ($cats). C'est un schema classique de malware qui veut survivre a un nettoyage partiel." "The same binary shows up in several startup mechanisms ($cats). This is a common pattern for malware trying to survive a partial cleanup.") `
                -FindingIds $ids `
                -InvestigateHints @(
                    (L "Verifier le fichier: $key" "Check the file: $key")
                    (L "Inspecter les entrees Run / Taches / Services liees a ce chemin" "Inspect the Run / Task / Service entries tied to this path")
                    (L "Ne pas supprimer sans backup / point de restauration" "Do not delete without a backup / restore point")
                )))
        }
    }

    # Suspicious path process + network
    $net = @($list | Where-Object { $_.Category -eq 'Network' })
    $proc = @($list | Where-Object { $_.Category -eq 'Process' -and (Test-AuditSuspiciousPath $_.Path) })
    foreach ($p in $proc) {
        $pkey = Get-AuditNormalizedPathKey $p.Path
        $relatedNet = @($net | Where-Object {
            $nkey = Get-AuditNormalizedPathKey $_.Path
            ($nkey -and $pkey -and $nkey -eq $pkey) -or ($_.Detail -like "*$($p.Meta.ProcessName)*") -or ($_.Evidence -like "*$pkey*")
        })
        if ($relatedNet.Count -gt 0) {
            $ids = @($p.Id) + @($relatedNet | ForEach-Object { $_.Id })
            $chains.Add((New-AuditChain `
                -Title (L "Implant potentiel actif" "Possible active implant") `
                -Severity 'Critical' `
                -Confidence 88 `
                -Narrative (L "Un executable depuis un emplacement inhabituel ($($p.Path)) etablit des connexions reseau. Combine processus suspect + trafic sortant = priorite haute d'investigation." "An executable from an unusual location ($($p.Path)) makes network connections. Suspicious process + outbound traffic = high investigation priority.") `
                -FindingIds $ids `
                -InvestigateHints @(
                    (L "Identifier la destination IP/domaine dans le finding reseau" "Identify the destination IP/domain in the network finding")
                    (L "Couper la connexion (airplane / firewall) puis analyser le fichier" "Cut the connection (airplane mode / firewall), then analyze the file")
                    (L "Scanner ce fichier avec Windows Defender / un AV a jour" "Scan this file with Windows Defender / an up-to-date AV")
                )))
        }
    }

    # LOLBins / encoded powershell
    $lol = @($list | Where-Object {
        $_.Evidence -match '(?i)powershell.*(enc|encoded|bypass|hidden)|cmd\.exe\s+/c|mshta|rundll32|regsvr32|bitsadmin|certutil\s+-urlcache|wscript|cscript' `
        -or $_.Detail -match '(?i)-enc |encodedcommand|bypass|downloadstring|invoke-expression|iex\('
    })
    if ($lol.Count -ge 1) {
        $ids = @($lol | ForEach-Object { $_.Id } | Select-Object -Unique)
        $sev = if ($lol.Count -ge 2) { 'Critical' } else { 'High' }
        $chains.Add((New-AuditChain `
            -Title (L "Living-off-the-land (LOLBin)" "Living-off-the-land (LOLBin)") `
            -Severity $sev `
            -Confidence 78 `
            -Narrative (L "Des outils Windows legitimes (PowerShell, cmd, mshta, rundll32...) sont utilises avec des arguments typiques d'attaque. Cela permet d'executer du code sans deposer un gros malware." "Legitimate Windows tools (PowerShell, cmd, mshta, rundll32...) are used with arguments typical of attacks. This allows running code without dropping a large malware file.") `
            -FindingIds $ids `
            -InvestigateHints @(
                (L "Lire la ligne de commande complete dans les findings" "Read the full command line in the findings")
                (L "Verifier le parent process (Office, navigateur, explorer)" "Check the parent process (Office, browser, explorer)")
                (L "Consulter l'historique PowerShell / ScriptBlock logging si active" "Review PowerShell history / ScriptBlock logging if enabled")
            )))
    }

    # Defender exclusion + exe in same area
    $excl = @($list | Where-Object { $_.Category -eq 'Defender' -and (Get-AuditFrText $_.Title) -match 'exclusion' })
    $hot = @($list | Where-Object { $_.Category -in @('Disk','Process','Startup') -and (Test-AuditSuspiciousPath $_.Path) })
    foreach ($e in $excl) {
        $exPath = [string]$e.Path
        if (-not $exPath) { continue }
        $hits = @($hot | Where-Object { $_.Path -and ($_.Path.ToLowerInvariant().StartsWith($exPath.ToLowerInvariant().TrimEnd('\') + '\') -or $_.Path -like "$exPath*") })
        if ($hits.Count -gt 0) {
            $ids = @($e.Id) + @($hits | ForEach-Object { $_.Id })
            $chains.Add((New-AuditChain `
                -Title (L "Exclusion Defender + activite dans la zone" "Defender exclusion + activity in the excluded area") `
                -Severity 'Critical' `
                -Confidence 90 `
                -Narrative (L "Une exclusion Windows Defender couvre un dossier ou des executables / artefacts suspects ont ete trouves. C'est un signal fort de contournement antivirus." "A Windows Defender exclusion covers a folder where suspicious executables / artifacts were found. This is a strong signal of antivirus evasion.") `
                -FindingIds $ids `
                -InvestigateHints @(
                    (L "Ouvrir Securite Windows -> Protection contre les virus -> Exclusions (lecture)" "Open Windows Security -> Virus protection -> Exclusions (read only)")
                    (L "Noter pourquoi cette exclusion existe (legitime vs. forcee)" "Note why this exclusion exists (legitimate vs. forced)")
                    (L "Analyser les fichiers listes hors exclusion (cle USB / autre PC)" "Analyze the listed files outside the exclusion (USB drive / other PC)")
                )))
        }
    }

    # Hosts / proxy traffic diversion
    $divert = @($list | Where-Object { $_.Category -in @('Hosts','Proxy') })
    if ($divert.Count -ge 1) {
        $ids = @($divert | ForEach-Object { $_.Id })
        $chains.Add((New-AuditChain `
            -Title (L "Detournement DNS / proxy" "DNS / proxy diversion") `
            -Severity $(if ($divert | Where-Object Severity -eq 'Critical') { 'Critical' } else { 'High' }) `
            -Confidence 75 `
            -Narrative (L "La resolution DNS (hosts) ou le proxy systeme a ete modifie. Le trafic web peut etre redirige vers des serveurs malveillants (phishing, vol de sessions)." "DNS resolution (hosts) or the system proxy was changed. Web traffic may be redirected to malicious servers (phishing, session theft).") `
            -FindingIds $ids `
            -InvestigateHints @(
                (L "Comparer C:\Windows\System32\drivers\etc\hosts aux entrees attendues" "Compare C:\Windows\System32\drivers\etc\hosts with the expected entries")
                (L "Verifier Parametres -> Reseau -> Proxy" "Check Settings -> Network -> Proxy")
                (L "Tester la navigation apres correction manuelle" "Test browsing after a manual fix")
            )))
    }

    # Unsigned service + listening / network
    $svc = @($list | Where-Object { $_.Category -eq 'Service' })
    $listen = @($list | Where-Object { $_.Category -eq 'Network' -and ((Get-AuditFrText $_.Title) -match 'ecoute|listen|port') })
    foreach ($s in $svc) {
        $skey = Get-AuditNormalizedPathKey $s.Path
        $rel = @($listen | Where-Object { (Get-AuditNormalizedPathKey $_.Path) -eq $skey -or $_.Detail -like "*$($s.Meta.ServiceName)*" })
        if ($rel.Count -gt 0) {
            $ids = @($s.Id) + @($rel | ForEach-Object { $_.Id })
            $chains.Add((New-AuditChain `
                -Title (L "Service suspect + port reseau" "Suspicious service + network port") `
                -Severity 'High' `
                -Confidence 80 `
                -Narrative (L "Un service marque suspect expose ou utilise le reseau. Pattern compatible avec un backdoor persistant." "A service flagged as suspicious exposes or uses the network. Pattern consistent with a persistent backdoor.") `
                -FindingIds $ids `
                -InvestigateHints @(
                    (L "services.msc -> proprietes du service (chemin, compte)" "services.msc -> service properties (path, account)")
                    (L "netstat / Get-NetTCPConnection pour confirmer le port" "netstat / Get-NetTCPConnection to confirm the port")
                )))
        }
    }

    # WMI persistence alone is already strong - amplify if scripts
    $wmi = @($list | Where-Object { $_.Category -eq 'WMI' })
    if ($wmi.Count -ge 1) {
        $ids = @($wmi | ForEach-Object { $_.Id })
        $chains.Add((New-AuditChain `
            -Title (L "Persistence WMI" "WMI persistence") `
            -Severity 'High' `
            -Confidence 85 `
            -Narrative (L "Des abonnements WMI (Filter/Consumer) peuvent relancer du code a chaque evenement systeme, souvent invisibles dans les dossiers Startup classiques." "WMI subscriptions (Filter/Consumer) can rerun code on each system event and are often invisible in the usual Startup folders.") `
            -FindingIds $ids `
            -InvestigateHints @(
                (L "Inspecter root\subscription (Filter, Consumer, Binding) en lecture" "Inspect root\subscription (Filter, Consumer, Binding) read-only")
                (L "Noter le chemin du script/commande consumer" "Note the path of the consumer script/command")
            )))
    }

    # Anti-forensics: shadow copies missing + recent installs / services
    $shadow = @($list | Where-Object { $_.Category -eq 'Hygiene' -and (Get-AuditFrText $_.Title) -match 'ombre|shadow|restauration' })
    $recent = @($list | Where-Object { $_.Category -in @('Software','Service','EventLog') })
    if ($shadow.Count -ge 1 -and $recent.Count -ge 2) {
        $ids = @($shadow | ForEach-Object { $_.Id }) + @($recent | Select-Object -First 5 | ForEach-Object { $_.Id })
        $chains.Add((New-AuditChain `
            -Title (L "Possible anti-forensics" "Possible anti-forensics") `
            -Severity 'Medium' `
            -Confidence 60 `
            -Narrative (L "Les copies d'ombre / restauration semblent absentes ou purgees, alors que d'autres changements recents sont visibles. Peut etre legitime (disque plein) ou tentative d'effacer des traces." "Shadow copies / restore points seem missing or purged, while other recent changes are visible. May be legitimate (full disk) or an attempt to erase traces.") `
            -FindingIds $ids `
            -InvestigateHints @(
                (L "Verifier l'espace disque et l'historique Protection du systeme" "Check disk space and the System Protection history")
                (L "Croiser avec les installs recentes dans les findings Software" "Cross-check with recent installs in the Software findings")
            )))
    }

    # Parent-child lol: Office spawning shells
    $parent = @($list | Where-Object { $_.Category -eq 'Process' -and (Get-AuditFrText $_.WhySuspicious) -match '(?i)parent|office|winword|excel|outlook' })
    if ($parent.Count -ge 1) {
        $ids = @($parent | ForEach-Object { $_.Id })
        $chains.Add((New-AuditChain `
            -Title (L "Chaine parent inhabituelle" "Unusual parent chain") `
            -Severity 'High' `
            -Confidence 72 `
            -Narrative (L "Un processus sensible (souvent Office ou navigateur) a lance un interpreteur / outil systeme. Schema frequent d'infection par document ou page web." "A sensitive process (often Office or a browser) launched an interpreter / system tool. Common pattern of infection through a document or web page.") `
            -FindingIds $ids `
            -InvestigateHints @(
                (L "Identifier le document / onglet ouvert au moment du scan" "Identify the document / tab open at scan time")
                (L "Desactiver les macros Office si non necessaires" "Disable Office macros if not needed")
            )))
    }

    # Remote access / possible espionnage
    $surv = @($list | Where-Object { $_.Category -eq 'Surveillance' })
    if ($surv.Count -ge 1) {
        $ids = @($surv | ForEach-Object { $_.Id })
        $sev = if ($surv | Where-Object Severity -eq 'Critical') { 'Critical' }
            elseif ($surv | Where-Object Severity -eq 'High') { 'High' }
            else { 'Medium' }
        $chains.Add((New-AuditChain `
            -Title (L "Possible canal de surveillance a distance" "Possible remote surveillance channel") `
            -Severity $sev `
            -Confidence 84 `
            -Narrative (L "Des outils ou ports d'acces distant / surveillance ont ete detectes (AnyDesk, TeamViewer, RDP, ecoute inhabituelle...). Cela peut etre legitime (vous aidez quelqu'un) ou indiquer qu'un tiers controle le PC." "Remote access / surveillance tools or ports were detected (AnyDesk, TeamViewer, RDP, unusual listener...). This may be legitimate (you help someone) or may indicate that a third party controls the PC.") `
            -FindingIds $ids `
            -InvestigateHints @(
                (L "Verifier si vous avez installe ces outils volontairement" "Check whether you installed these tools on purpose")
                (L "Onglet Reseau: filtrer Suspectes / Ecoute" "Network tab: filter Suspicious / Listening")
                (L "Desactiver RDP si inutile (Parametres -> Systeme -> Bureau a distance) - manuellement" "Disable RDP if not needed (Settings -> System -> Remote Desktop) - manually")
                (L "Couper le reseau et relancer un scan pour voir ce qui insiste a se connecter" "Disconnect the network and scan again to see what keeps trying to connect")
            )))
    }

    # Surveillance + outbound from same process path
    $survHigh = @($surv | Where-Object { $_.Severity -in @('High','Critical') })
    $netOut = @($list | Where-Object { $_.Category -eq 'Network' -and (Get-AuditFrText $_.Title) -match 'Sortante' })
    foreach ($s in $survHigh) {
        $sp = Get-AuditNormalizedPathKey $s.Path
        $hits = @($netOut | Where-Object {
            (Get-AuditNormalizedPathKey $_.Path) -eq $sp -or $_.Detail -like "*$($s.Meta.ProcessName)*"
        })
        if ($hits.Count -gt 0) {
            $ids = @($s.Id) + @($hits | Select-Object -First 5 | ForEach-Object { $_.Id })
            $chains.Add((New-AuditChain `
                -Title (L "Acces distant + trafic sortant actif" "Remote access + active outbound traffic") `
                -Severity 'Critical' `
                -Confidence 90 `
                -Narrative (L "Un outil marque surveillance/acces distant etablit aussi des connexions sortantes. Priorite: confirmer l'operateur legitime derriere cette session." "A tool flagged as surveillance/remote access also makes outbound connections. Priority: confirm the legitimate operator behind this session.") `
                -FindingIds $ids `
                -InvestigateHints @(
                    (L "Noter l'IP distante dans les findings Network" "Note the remote IP in the Network findings")
                    (L "Fermer la session remote-access si ce n'est pas vous" "Close the remote-access session if it is not you")
                )))
        }
    }

    # USB + account activity
    $usb = @($list | Where-Object { $_.Category -eq 'USB' -and $_.Severity -in @('Low','Medium','High') })
    $accRecent = @($list | Where-Object { $_.Category -eq 'Account' -and (Get-AuditFrText $_.Title) -match '(?i)recent|Administrateurs|Echecs' })
    if ($usb.Count -ge 2 -and $accRecent.Count -ge 1) {
        $ids = @($usb | Select-Object -First 5 | ForEach-Object { $_.Id }) + @($accRecent | Select-Object -First 3 | ForEach-Object { $_.Id })
        $chains.Add((New-AuditChain `
            -Title (L "USB + activite comptes" "USB + account activity") `
            -Severity 'Medium' `
            -Confidence 62 `
            -Narrative (L "Plusieurs peripheriques USB notables coexistent avec des signaux comptes (recent, admin, echecs). Scenario possible: cle USB + creation de compte local." "Several notable USB devices coexist with account signals (recent, admin, failures). Possible scenario: USB drive + local account creation.") `
            -FindingIds $ids `
            -InvestigateHints @(
                (L "Comparer les USBSTOR a vos cles connues" "Compare the USBSTOR entries with your known drives")
                (L "Verifier les membres du groupe Administrateurs" "Check the members of the Administrators group")
            )))
    }

    # Wi-Fi / DNS
    $wifiDns = @($list | Where-Object { $_.Category -in @('Wifi','Dns') -and $_.Severity -in @('Low','Medium','High') })
    if ($wifiDns.Count -ge 1) {
        $ids = @($wifiDns | ForEach-Object { $_.Id })
        $chains.Add((New-AuditChain `
            -Title (L "Surface Wi-Fi / DNS" "Wi-Fi / DNS surface") `
            -Severity $(if ($wifiDns | Where-Object Severity -eq 'Medium') { 'Medium' } else { 'Low' }) `
            -Confidence 68 `
            -Narrative (L "Profils Wi-Fi nombreux ou DNS non standard detectes. Un hotspot malveillant ou un DNS pirate peut detourner le trafic." "Many Wi-Fi profiles or non-standard DNS detected. A malicious hotspot or rogue DNS can divert traffic.") `
            -FindingIds $ids `
            -InvestigateHints @(
                (L "Parametres -> Reseau -> Wi-Fi -> reseaux connus" "Settings -> Network -> Wi-Fi -> known networks")
                (L "ipconfig /all pour confirmer les serveurs DNS" "ipconfig /all to confirm the DNS servers")
            )))
    }

    # COM / Shell
    $comShell = @($list | Where-Object { $_.Category -in @('COM','Shell') -and $_.Severity -in @('Medium','High','Critical') })
    if ($comShell.Count -ge 1) {
        $ids = @($comShell | ForEach-Object { $_.Id })
        $chains.Add((New-AuditChain `
            -Title (L "Hijack COM / extension shell" "COM hijack / shell extension") `
            -Severity $(if ($comShell | Where-Object Severity -eq 'High') { 'High' } else { 'Medium' }) `
            -Confidence 76 `
            -Narrative (L "Des serveurs COM ou extensions shell pointent vers des zones sensibles ou des editeurs inhabituels. Technique de persistence discrete." "COM servers or shell extensions point to sensitive locations or unusual publishers. A discreet persistence technique.") `
            -FindingIds $ids `
            -InvestigateHints @(
                (L "Noter le CLSID et le chemin InprocServer32/LocalServer32" "Note the CLSID and the InprocServer32/LocalServer32 path")
                (L "Verifier la signature du DLL/EXE cible" "Check the signature of the target DLL/EXE")
            )))
    }

    return @($chains | Sort-Object @{
        Expression = {
            switch ($_.Severity) { 'Critical' { 0 } 'High' { 1 } 'Medium' { 2 } 'Low' { 3 } default { 4 } }
        }
    }, @{ Expression = { -$_.Confidence } })
}
