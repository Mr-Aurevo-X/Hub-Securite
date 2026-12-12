# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Mr-Aurevo-X

#Requires -Version 5.1
# Audit.Accounts.ps1 - Comptes locaux + echantillon logons 4624/4625

function Invoke-AuditAccountsScan {
    $findings = New-Object System.Collections.Generic.List[object]
    Write-AuditProgress -Phase 'Accounts' -Percent 10 -Detail (L 'Comptes locaux...' 'Local accounts...')

    $cutoff = (Get-Date).AddDays(-30)
    try {
        Get-LocalUser -ErrorAction SilentlyContinue | ForEach-Object {
            $u = $_
            $name = [string]$u.Name
            $created = $null
            try { $created = [datetime]$u.PasswordLastSet } catch { }
            try {
                if ($u.PSObject.Properties.Name -contains 'AccountExpires') { }
                # Approximate "recent" via SID creation time is hard; use PasswordLastSet + Enabled as signals
            } catch { }

            if ($u.Enabled -and $u.PasswordNeverExpires) {
                $findings.Add((New-AuditFinding -Category 'Account' -Severity 'Low' `
                    -Title (L "Mot de passe n'expire jamais: $name" "Password never expires: $name") `
                    -Evidence $name `
                    -WhySuspicious (L 'Compte local sans expiration de mot de passe - politique faible.' 'Local account without password expiration - weak policy.') `
                    -Meta @{ User = $name }))
            }

            if ($u.Enabled -and $created -and $created -gt $cutoff) {
                $findings.Add((New-AuditFinding -Category 'Account' -Severity 'Medium' `
                    -Title (L "Compte recent (mdp < 30j): $name" "Recent account (password < 30 days): $name") `
                    -Detail ("PasswordLastSet={0}" -f $created.ToString('s')) `
                    -Evidence $name `
                    -WhySuspicious (L 'Compte local avec mot de passe change/cree recemment - verifier legitimite.' 'Local account with a recently changed/created password - check legitimacy.') `
                    -Meta @{ User = $name; When = $created.ToString('o') }))
            }
        }
    }
    catch { }

    Write-AuditProgress -Phase 'Accounts' -Percent 35 -Detail (L 'Administrateurs...' 'Administrators...')
    try {
        $admins = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue)
        foreach ($a in $admins) {
            $n = [string]$a.Name
            if ($n -match '(?i)\\Administrator$' -or $n -match '(?i)^Administrateur$') { continue }
            $findings.Add((New-AuditFinding -Category 'Account' -Severity 'Medium' `
                -Title (L "Membre Administrateurs: $n" "Administrators member: $n") `
                -Detail ([string]$a.ObjectClass) `
                -Evidence $n `
                -WhySuspicious (L 'Compte avec privileges eleves - verifier si attendu.' 'Account with elevated privileges - check whether expected.') `
                -Meta @{ User = $n }))
        }
    }
    catch { }

    Write-AuditProgress -Phase 'Accounts' -Percent 55 -Detail 'Logons Security 4624/4625...'
    $since = (Get-Date).AddDays(-7)
    try {
        $ok = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4624; StartTime = $since } -MaxEvents 80 -ErrorAction SilentlyContinue)
        $netLogons = 0
        $remoteUsers = @{}
        foreach ($e in $ok) {
            try {
                $xml = [xml]$e.ToXml()
                $data = @{}
                foreach ($d in $xml.Event.EventData.Data) {
                    $data[$d.Name] = [string]$d.'#text'
                }
                $logonType = [string]$data['LogonType']
                $user = [string]$data['TargetUserName']
                $ip = [string]$data['IpAddress']
                # 3=Network, 10=RemoteInteractive
                if ($logonType -in @('3','10') -and $user -and $user -notmatch '(?i)^(ANONYMOUS|DWM-|UMFD-|LOCAL SERVICE|NETWORK SERVICE|SYSTEM)') {
                    $netLogons++
                    if ($ip -and $ip -notin @('-','127.0.0.1','::1')) {
                        $remoteUsers["$user@$ip"] = $true
                    }
                }
            }
            catch { }
        }
        if ($netLogons -gt 0) {
            $sev = if ($remoteUsers.Count -gt 3) { 'High' } elseif ($remoteUsers.Count -gt 0) { 'Medium' } else { 'Low' }
            $sample = (@($remoteUsers.Keys) | Select-Object -First 8) -join ', '
            $findings.Add((New-AuditFinding -Category 'Account' -Severity $sev `
                -Title (L "Logons reseau/RDP 7j: $netLogons" "Network/RDP logons (7 days): $netLogons") `
                -Detail $sample `
                -Evidence 'Event 4624' `
                -WhySuspicious (L 'Connexions reseau ou interactives a distance recentes - verifier origines.' 'Recent network or remote interactive logons - check their origin.') `
                -Meta @{ Count = $netLogons }))
        }
    }
    catch { }

    try {
        $fail = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625; StartTime = $since } -MaxEvents 60 -ErrorAction SilentlyContinue)
        if ($fail.Count -ge 5) {
            $sev = if ($fail.Count -ge 20) { 'High' } else { 'Medium' }
            $findings.Add((New-AuditFinding -Category 'Account' -Severity $sev `
                -Title (L "Echecs de logon 7j: $($fail.Count)" "Failed logons (7 days): $($fail.Count)") `
                -Evidence 'Event 4625' `
                -WhySuspicious (L 'Nombreux echecs d''authentification - possible brute-force ou mauvais identifiants.' 'Many authentication failures - possible brute force or wrong credentials.') `
                -Meta @{ Count = $fail.Count }))
        }
        elseif ($fail.Count -gt 0) {
            $findings.Add((New-AuditFinding -Category 'Account' -Severity 'Info' `
                -Title (L "Echecs de logon 7j: $($fail.Count)" "Failed logons (7 days): $($fail.Count)") `
                -Evidence 'Event 4625' `
                -WhySuspicious (L 'Quelques echecs de logon - souvent benins.' 'A few failed logons - often benign.')))
        }
    }
    catch { }

    Write-AuditProgress -Phase 'Accounts' -Percent 95 -Detail 'Accounts OK'
    return $findings
}
