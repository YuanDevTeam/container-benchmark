# Prompt from the local desktop, without waiting for a VPN rebuild. The
# prompt delay and the actual time until Windows sees link-up are distinct.
function Wait-WiredLink([bool]$Connected, [int]$Seconds, $WiredId, $WifiId, [scriptblock]$Record) {
    $limit = [datetime]::UtcNow.AddSeconds(150)
    $found = $false
    while ([datetime]::UtcNow -lt $limit -and !(Test-Path -LiteralPath "$root\cancel")) {
        $wire = Get-NetAdapter -InterfaceIndex $Ethernet -ErrorAction SilentlyContinue
        if ($wire -and $wire.InterfaceGuid -ne $WiredId) { throw 'Different wired adapter' }
        if ($Connected -and $wire -and !$found) {
            & $Record "wired adapter present delay=$Seconds"
            $found = $true
        }
        if (($wire.Status -eq 'Up') -eq $Connected) {
            $clock = [Diagnostics.Stopwatch]::StartNew()
            & $Record "observed linkUp=$Connected delay=$Seconds"
            $radio = Get-NetAdapter -InterfaceIndex $Wifi
            if ($radio.Status -ne 'Up' -or $radio.InterfaceGuid -ne $WifiId) { throw 'Wi-Fi lost or replaced' }
            if (!$Connected -and $Seconds) {
                $wait = $Seconds * 1000 - $clock.ElapsedMilliseconds
                if ($wait -gt 0) { Start-Sleep -Milliseconds $wait }
                if (Test-Path -LiteralPath "$root\cancel") { throw 'Run cancelled' }
                & $Record "ready to plug delay=$Seconds"
            }
            return
        }
        Start-Sleep -Milliseconds 60
    }
    throw 'Cable transition timed out or cancelled'
}
