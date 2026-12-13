# Observer only. Display the current requested action locally during link loss.
param(
    [Parameter(Mandatory)][string]$RunDir,
    [Parameter(Mandatory)][ValidateSet('Wintun','UWP')][string]$Backend
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
# A hidden PowerShell console can also hide the first Win32 ShowWindow.
# Show just the instruction form, leaving the console hidden.
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class VoleCablePrompt {
    [DllImport("user32.dll")]
    public static extern bool ShowWindow(IntPtr handle, int command);
}
'@
$view = [Windows.Forms.Form]::new()
$view.Text = "Vole  |  $Backend"
$view.StartPosition = 'CenterScreen'
$view.TopMost = $true
$view.ClientSize = [Drawing.Size]::new(560,150)
$label = [Windows.Forms.Label]::new()
$label.Dock = 'Fill'
$label.TextAlign = 'MiddleCenter'
$label.Font = [Drawing.Font]::new('Microsoft YaHei UI',16)
$view.Controls.Add($label)
$file = if ($Backend -eq 'Wintun') { 'priority.log' } else { 'uwp.log' }
$path = Join-Path $RunDir $file
$until = [datetime]::UtcNow.AddMinutes(18)
$last = ''
$view.Show()
[void][VoleCablePrompt]::ShowWindow($view.Handle, 5)
try {
    while ($view.Visible -and [datetime]::UtcNow -lt $until) {
        $lines = @(Get-Content -LiteralPath $path -ErrorAction SilentlyContinue)
        $actions = @($lines | Where-Object { $_ -match 'ready to (unplug|plug)' })
        $step = $actions.Count
        $finished = $lines -match 'PASS|FAIL|finished|disconnected and cleaned up'
        $round = [math]::Ceiling($step / 2)
        if ($finished) { $action = '本轮已结束，请保持网线插好' }
        elseif (!$step) { $action = '正在准备，请保持网线插好' }
        elseif ($actions[-1] -match 'ready to unplug delay=(\d+)') { $action = "快速 $($Matches[1]) 秒    请拔出网线" }
        elseif ($actions[-1] -match 'ready to plug delay=(\d+)') { $action = "快速 $($Matches[1]) 秒    请立即插回网线" }
        elseif ($actions[-1] -match 'ready to unplug wifi-only') { $action = '单卡启动    请拔出网线' }
        elseif ($actions[-1] -match 'ready to unplug') { $action = "第 $round 次    请拔出网线" }
        else { $action = "第 $round 次    请插回网线" }
        if ($action -ne $last) {
            $label.Text = "$action" + [Environment]::NewLine + '保持 Wi-Fi 在线，等提示变化后再操作'
            $last = $action
            $view.Activate()
        }
        [Windows.Forms.Application]::DoEvents()
        if ($finished) { Start-Sleep -Seconds 3; break }
        Start-Sleep -Milliseconds 150
    }
} finally {
    $view.Dispose()
}
