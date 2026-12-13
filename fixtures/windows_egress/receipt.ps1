# One writer per report. A simultaneous Select-String can briefly deny the
# append on Windows PowerShell. Retry only the open, never a partial write.
function Add-BindingReceipt([string]$Path, [string]$Message) {
    $line = "{0:o} {1}`r`n" -f [datetime]::UtcNow,$Message
    $bytes = [Text.Encoding]::UTF8.GetBytes($line)
    for ($attempt = 0; ; $attempt++) {
        try {
            $file = [IO.File]::Open($Path, 'Append', 'Write', 'ReadWrite')
            break
        } catch [IO.IOException] {
            if ($attempt -ge 25 -or ($_.Exception.HResult -band 0xffff) -ne 32) { throw }
            Start-Sleep -Milliseconds 20
        }
    }
    try { $file.Write($bytes, 0, $bytes.Length) } finally { $file.Dispose() }
}
