# WebGoat 审计进度监控脚本
# 用法: powershell -File scripts/monitor-webgoat-audit.ps1
$TaskId = "task_1783606763_eb805878"
$BaseUrl = "http://127.0.0.1:7788/api"
$LogFile = "d:\Tools\AI\Aisast\audit-system\data\audit-sessions\webgoat-progress.log"
$IntervalSec = 60

function Write-Log($msg) {
    $line = "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') $msg"
    Add-Content -Path $LogFile -Value $line -Encoding UTF8
    Write-Host $line
}

Write-Log "=== 开始监控任务 $TaskId ==="

while ($true) {
    try {
        $task = Invoke-RestMethod -Uri "$BaseUrl/tasks/$TaskId" -TimeoutSec 10
        $findings = @()
        $endpoints = @()
        try { $findings = Invoke-RestMethod -Uri "$BaseUrl/tasks/$TaskId/findings" -TimeoutSec 10 } catch {}
        try { $endpoints = Invoke-RestMethod -Uri "$BaseUrl/tasks/$TaskId/endpoints" -TimeoutSec 10 } catch {}
        $queue = @()
        try { $queue = Invoke-RestMethod -Uri "$BaseUrl/tasks/$TaskId/endpoint-tasks" -TimeoutSec 10 } catch {}

        $qSuccess = ($queue | Where-Object { $_.status -eq 'success' }).Count
        $qFailed = ($queue | Where-Object { $_.status -eq 'failed' }).Count
        $qTotal = $queue.Count

        Write-Log "status=$($task.status) phase=$($task.current_phase) endpoints=$($endpoints.Count) findings=$($findings.Count) queue=$qSuccess/$qTotal success failed=$qFailed llm_seq=$($task.event_sequence)"

        $terminal = @('completed','failed','cancelled','stuck')
        if ($task.status -in $terminal) {
            Write-Log "=== 任务终态: $($task.status) failed_phase=$($task.failed_phase) ==="
            break
        }
    } catch {
        Write-Log "ERROR: $($_.Exception.Message)"
    }
    Start-Sleep -Seconds $IntervalSec
}

Write-Log "=== 监控结束 ==="
