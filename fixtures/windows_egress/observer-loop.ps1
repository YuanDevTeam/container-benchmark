# Windows PowerShell 5.1. Only the signed-in user's read-only snapshot runs here.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$encoding = [Text.UTF8Encoding]::new($false)
$reader = [IO.StreamReader]::new([Console]::OpenStandardInput(), $encoding)
$writer = [IO.StreamWriter]::new([Console]::OpenStandardOutput(), $encoding)
$scriptPath = Join-Path $PSScriptRoot 'observe.ps1'
$sequence = 0
while ($null -ne ($request = $reader.ReadLine())) {
    $sequence++
    $env:VOLE_EGRESS_OBSERVE = $request
    try {
        # Each invocation gets a fresh child scope. Never dot-source the probe.
        $reply = @(& $scriptPath)
        if ($reply.Count -ne 1 -or $reply[0] -isnot [string]) { exit 1 }
        $writer.WriteLine(('{0} {1}' -f $sequence, $reply[0]))
        $writer.Flush()
    } finally {
        $env:VOLE_EGRESS_OBSERVE = $null
        $reply = $null
        $request = $null
        $Error.Clear()
    }
}
