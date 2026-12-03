param(
    [string]$TaskName = "GeminiSpaceMCP",
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot

if ($Uninstall) {
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        Write-Host "已移除排程工作: $TaskName" -ForegroundColor Yellow
    } else {
        Write-Host "找不到排程工作: $TaskName" -ForegroundColor Gray
    }
    exit 0
}

$NodeExe = (Get-Command node -ErrorAction Stop).Source
$EntryScript = Join-Path $RepoRoot "dist\cli.js"
if (-not (Test-Path $EntryScript)) {
    throw "找不到 $EntryScript，請先執行 pnpm build。"
}

$Action = New-ScheduledTaskAction `
    -Execute $NodeExe `
    -Argument "--import ./bin/silence-sqlite-warning.js dist/cli.js serve" `
    -WorkingDirectory $RepoRoot

$Trigger = New-ScheduledTaskTrigger -AtLogOn
$Settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -RestartCount 3 `
    -RestartInterval (New-TimeSpan -Minutes 1) `
    -ExecutionTimeLimit ([TimeSpan]::Zero)

Register-ScheduledTask `
    -TaskName $TaskName `
    -Action $Action `
    -Trigger $Trigger `
    -Settings $Settings `
    -Description "Gemini Space (devspace) MCP Server background service" `
    -Force | Out-Null

Write-Host "已成功註冊背景排程工作: $TaskName" -ForegroundColor Green
Write-Host "可執行 Start-ScheduledTask -TaskName $TaskName 立即啟動。" -ForegroundColor Cyan