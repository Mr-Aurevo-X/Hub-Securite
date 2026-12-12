# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Mr-Aurevo-X

#Requires -Version 5.1
# Audit.Devices.ps1 - USB / PnP (lecture seule)

function Invoke-AuditDevicesScan {
    $findings = New-Object System.Collections.Generic.List[object]
    Write-AuditProgress -Phase 'Devices' -Percent 10 -Detail 'PnP USB...'

    try {
        $usb = @(Get-PnpDevice -Class USB -ErrorAction SilentlyContinue | Select-Object -First 120)
        foreach ($d in $usb) {
            $name = [string]$d.FriendlyName
            $status = [string]$d.Status
            $id = [string]$d.InstanceId
            if ([string]::IsNullOrWhiteSpace($name)) { continue }
            $sev = 'Info'
            $why = (L 'Peripherique USB inventorie.' 'USB device inventoried.')
            if ($status -eq 'Error' -or $status -eq 'Unknown') {
                $sev = 'Low'
                $why = (L 'Peripherique USB en etat inhabituel.' 'USB device in an unusual state.')
            }
            if ($name -match '(?i)unknown|generic|composite|hid.?compliant' -and $status -eq 'OK') {
                $sev = 'Low'
                $why = (L 'Nom generique - verifier si peripherique attendu (HID/clavier/souris).' 'Generic name - check that the device is expected (HID/keyboard/mouse).')
            }
            $findings.Add((New-AuditFinding -Category 'USB' -Severity $sev `
                -Title ("USB: {0}" -f $name) `
                -Detail ("Status={0}" -f $status) `
                -Evidence $id `
                -WhySuspicious $why `
                -Meta @{ Status = $status; Class = 'USB' }))
        }
    }
    catch { }

    Write-AuditProgress -Phase 'Devices' -Percent 45 -Detail (L 'USBSTOR historique...' 'USBSTOR history...')
    try {
        $usbstor = 'HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR'
        if (Test-Path -LiteralPath $usbstor) {
            Get-ChildItem -LiteralPath $usbstor -ErrorAction SilentlyContinue | ForEach-Object {
                $prod = $_.PSChildName
                Get-ChildItem -LiteralPath $_.PSPath -ErrorAction SilentlyContinue | Select-Object -First 3 | ForEach-Object {
                    $inst = $_.PSChildName
                    $props = Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue
                    $friendly = if ($props.FriendlyName) { [string]$props.FriendlyName } else { $prod }
                    $findings.Add((New-AuditFinding -Category 'USB' -Severity 'Info' `
                        -Title ("USBSTOR: {0}" -f $friendly) `
                        -Detail ("Instance={0}" -f $inst) `
                        -Evidence $prod `
                        -WhySuspicious (L 'Stockage de masse USB deja branche sur cette machine (historique registre).' 'USB mass storage previously connected to this machine (registry history).') `
                        -Meta @{ Product = $prod; Instance = $inst }))
                }
            }
        }
    }
    catch { }

    Write-AuditProgress -Phase 'Devices' -Percent 75 -Detail (L 'Peripheriques problematiques...' 'Problem devices...')
    try {
        Get-PnpDevice -Status Error -ErrorAction SilentlyContinue | Select-Object -First 40 | ForEach-Object {
            $findings.Add((New-AuditFinding -Category 'USB' -Severity 'Low' `
                -Title ("PnP Error: {0}" -f $_.FriendlyName) `
                -Detail ([string]$_.Class) `
                -Evidence ([string]$_.InstanceId) `
                -WhySuspicious (L 'Peripherique en erreur - peut indiquer driver manquant ou materiel deconnecte.' 'Device in error - may indicate a missing driver or disconnected hardware.')))
        }
    }
    catch { }

    Write-AuditProgress -Phase 'Devices' -Percent 95 -Detail 'Devices OK'
    return $findings
}
