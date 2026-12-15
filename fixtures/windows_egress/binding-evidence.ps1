# Pure checks shared by the live observer and offline test fixtures.
function Test-CableEvidence($Rows, $Provider, [bool]$Rebuilt, [bool]$Connected, [string]$Old, [int]$Ethernet, [int]$Wifi) {
    $requests = @($Rows -eq 'requesting one Windows VPN profile activation').Count
    $stops = @($Rows -eq 'Session Host stopped').Count
    $starts = @($Rows -eq 'Session Host starting').Count
    $cleanups = @($Rows -eq 'Windows network recovery requested after session cleanup').Count
    if ($Rebuilt) {
        # The old Session Host awaits ConnectProfileAsync. Its final log line
        # can follow the new Host's first binding.
        if ($requests -ne 1 -or $starts -ne 1 -or $cleanups -ne 1 -or $Old -ne 'none') {
            throw 'Expected one controlled activation and a fresh binding'
        }
        if (@($Rows -match '^Windows VPN Provider exit code=[01] disconnected=true$').Count -ne 1 -or
            @($Rows -eq 'shared packet mapping opened').Count -ne 1 -or
            @($Provider -eq 'shared packet mapping accepted by Session Host').Count -ne 1) {
            throw 'Missing confirmed Provider exit or new packet mapping'
        }
        if ($stops -ne 1 -or @($Provider -eq 'Session Host stopped').Count -ne 1) { return $false }
    } else {
        if ($requests -or $starts -or $stops -or $cleanups) { throw 'Unexpected session replacement' }
        $expected = if (!$Connected -or $Rows -contains 'binding probe withdrawn') { 'revoked' } else { 'draining' }
        if ($Old -ne $expected) { throw "Expected old=$expected, got old=$Old" }
    }
    # After the first cable loss Wi-Fi owns the wake transport. Only
    # switching business traffic back to Ethernet requires both approvals.
    $approval = $Provider -match '^binding approval ' | Select-Object -Last 1
    if (!$approval -or $approval -notmatch "^binding approval anchor=$Wifi .*interfaces=.*\b$Wifi\b") { return $false }
    if ($Connected -and ($approval -notmatch 'verified=true' -or
        $approval -notmatch "interfaces=.*\b$Ethernet\b")) { return $false }
    return $true
}
