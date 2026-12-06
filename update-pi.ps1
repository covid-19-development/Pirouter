# Installs the latest router software from this folder onto the Pi.
# Hops the laptop onto the Pi's Wi-Fi, copies the files, asks for the Pi password once
# (for the admin command that installs them), then goes back to the home Wi-Fi.
param([string]$PiWifi = "Pi Router", [string]$HomeWifi = "FastAndFurious")
$ErrorActionPreference = "Continue"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$pi = "dxsmileyxd@10.42.0.1"

function Wait-Pi {
    for ($i = 0; $i -lt 30; $i++) {
        $c = New-Object Net.Sockets.TcpClient
        try { if ($c.ConnectAsync("10.42.0.1", 22).Wait(1500) -and $c.Connected) { $c.Dispose(); return $true } } catch {}
        $c.Dispose(); Start-Sleep 2
    }
    return $false
}

try {
    $onPi = (netsh wlan show interfaces) -match "SSID\s+:\s+$([regex]::Escape($PiWifi))\s*$"
    if (-not $onPi) {
        Write-Host "Switching to $PiWifi..." -ForegroundColor Cyan
        netsh wlan connect name="$PiWifi" | Out-Null
    }
    if (-not (Wait-Pi)) { Write-Host "Can't reach the Pi. Is it on?" -ForegroundColor Red; exit 1 }

    Write-Host "Copying files..." -ForegroundColor Cyan
    scp -q -o BatchMode=yes "$here\pi\router.py" "$here\pi\sing-box.json" "${pi}:/tmp/"
    scp -q -o BatchMode=yes -r "$here\pi\portal" "${pi}:/tmp/portal-new"
    if ($LASTEXITCODE -ne 0) { Write-Host "Copy failed." -ForegroundColor Red; exit 1 }

    Write-Host "Type the Pi password when asked (nothing shows while you type):" -ForegroundColor Cyan
    ssh -t $pi "sudo sh -c 'install -m 755 /tmp/router.py /opt/pirouter/router.py && install -m 644 /tmp/sing-box.json /etc/pirouter/sing-box.json && cp -r /tmp/portal-new/. /opt/pirouter/portal/ && rm -rf /tmp/portal-new && (systemctl restart pirouter-singbox; systemctl restart pirouter) >/dev/null 2>&1 &' && echo INSTALLED"
    Write-Host "Waiting for the Pi to come back..." -ForegroundColor Cyan
    Start-Sleep 15
    netsh wlan connect name="$PiWifi" | Out-Null
    if (Wait-Pi) {
        ssh -o BatchMode=yes $pi "systemctl is-active pirouter pirouter-singbox; journalctl -u pirouter -n 12 --no-pager -o cat"
    }
}
finally {
    Write-Host "Going back to $HomeWifi..." -ForegroundColor Cyan
    netsh wlan connect name="$HomeWifi" | Out-Null
    Start-Sleep 5
    Write-Host "DONE" -ForegroundColor Green
}
