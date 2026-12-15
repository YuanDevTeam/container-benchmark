# Dot-source from the interactive controller. Only the caller checks the link.
function Show-EgressCablePrompt([bool]$Connect, [int]$Seconds, [scriptblock]$Ready) {
    if ($Seconds -lt 1 -or !$Ready) { throw 'Expected a timeout and a cable check' }
    if (![Environment]::UserInteractive) { throw 'An interactive desktop is required' }
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    if (!('EgressCableWindow' -as [type])) {
        # A hidden parent console may suppress the first ShowWindow call.
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class EgressCableWindow {
    [DllImport("user32.dll")]
    public static extern bool ShowWindow(IntPtr handle, int command);
}
'@
    }

    $instruction = if ($Connect) { '请插回原有线网卡或网线' } else { '请拔出有线网卡或网线，等提示再插回' }
    $dialog = [Windows.Forms.Form]::new()
    $promptFont = $null
    try {
        $dialog.Text = 'Vole UWP 双网卡验证'
        $dialog.StartPosition = 'CenterScreen'
        $dialog.TopMost = $true
        $dialog.FormBorderStyle = 'FixedDialog'
        $dialog.MinimizeBox = $false
        $dialog.MaximizeBox = $false
        $dialog.AutoSize = $true
        $dialog.AutoSizeMode = 'GrowAndShrink'
        $dialog.Padding = [Windows.Forms.Padding]::new(24)
        $promptFont = [Drawing.Font]::new('Microsoft YaHei UI', 16)
        $label = [Windows.Forms.Label]::new()
        $dialog.Controls.Add($label)
        $label.Font = $promptFont
        $label.AutoSize = $true
        $label.TextAlign = 'MiddleCenter'
        $label.Location = [Drawing.Point]::new(24, 24)
        $template = "$instruction`r`n请保持 Wi-Fi 开启，无需点击`r`n自动检测中，剩余 {0} 秒"
        $label.Text = $template -f $Seconds
        $dialog.Show()
        [void][EgressCableWindow]::ShowWindow($dialog.Handle, 5)
        $dialog.Activate()

        # Pump messages and evaluate the caller's script block on this thread.
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $nextCheck = 0
        while ($clock.Elapsed.TotalSeconds -lt $Seconds) {
            [Windows.Forms.Application]::DoEvents()
            if (!$dialog.Visible) { throw 'Cable prompt closed by user' }
            $label.Text = $template -f [Math]::Ceiling($Seconds - $clock.Elapsed.TotalSeconds)
            if ($clock.ElapsedMilliseconds -ge $nextCheck) {
                $nextCheck = $clock.ElapsedMilliseconds + 400
                if (& $Ready) { return }
            }
            Start-Sleep -Milliseconds 50
        }
        throw 'Timed out waiting for cable change'
    } finally {
        $dialog.Dispose()
        if ($promptFont) { $promptFont.Dispose() }
    }
}
