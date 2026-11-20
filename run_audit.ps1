$ErrorActionPreference = "Stop"
Set-Location "D:\Tools\AI\Aisast\audit-system"
$env:PYTHONPATH = "$PWD;$PWD\_site"

# 1. start server as background job
$job = Start-Job -ScriptBlock {
    Set-Location "D:\Tools\AI\Aisast\audit-system"
    $env:PYTHONPATH = "$PWD;$PWD\_site"
    python start.py --port 7788 2>&1
}
Write-Host "Server job started: $($job.Id)"

# 2. wait for health
$ok = $false
for ($i=0; $i -lt 30; $i++) {
    Start-Sleep -Seconds 1
    try {
        $h = Invoke-RestMethod -Uri "http://127.0.0.1:7788/api/health" -Method Get -TimeoutSec 3
        Write-Host "Health: $($h | ConvertTo-Json -Compress)"
        $ok = $true; break
    } catch { Write-Host "waiting... ($i)" }
}
if (-not $ok) { Write-Host "SERVER FAILED TO START"; Receive-Job $job | Select-Object -Last 20; Stop-Job $job; Remove-Job $job; exit 1 }

# 3. create task
$body = @{
    repo_path = "D:\Tools\AI\Aisast\sample-java"
    repo_type = "local"
    audit_mode = "full_project"
    project_type = "toc"
    is_public = $true
    has_auth = $false
    max_iterations = 2000
    timeout_seconds = 1800
    hard_deadline_seconds = 7200
    max_endpoints = 1000
    max_llm_calls = 100000
    max_tool_calls = 100000
    max_tool_calls_per_endpoint = 500
    max_cost_cents = 100000
} | ConvertTo-Json
$task = Invoke-RestMethod -Uri "http://127.0.0.1:7788/api/tasks" -Method Post -Body $body -ContentType "application/json" -TimeoutSec 10
$taskId = $task.id
Write-Host "Task created: $taskId status=$($task.status)"

# 4. poll status
$start = Get-Date
$maxWait = 540  # seconds
$lastPhase = ""
while ($true) {
    Start-Sleep -Seconds 5
    $elapsed = ((Get-Date) - $start).TotalSeconds
    try {
        $t = Invoke-RestMethod -Uri "http://127.0.0.1:7788/api/tasks/$taskId" -Method Get -TimeoutSec 10
    } catch { Write-Host "poll error: $_"; continue }
    if ($t.current_phase -ne $lastPhase) {
        Write-Host ("[{0:N0}s] status={1} phase={2}" -f $elapsed, $t.status, $t.current_phase)
        $lastPhase = $t.current_phase
    }
    if ($t.status -in @("completed","failed","cancelled")) {
        Write-Host "FINAL status=$($t.status) phase=$($t.current_phase) failedPhase=$($t.failed_phase) lastOk=$($t.last_successful_phase)"
        break
    }
    if ($elapsed -gt $maxWait) {
        Write-Host "TIMEOUT after ${elapsed}s, status=$($t.status)"; break
    }
}

# 5. findings
Write-Host "=== FINDINGS ==="
try {
    $findings = Invoke-RestMethod -Uri "http://127.0.0.1:7788/api/tasks/$taskId/findings" -Method Get -TimeoutSec 10
    Write-Host "count=$($findings.Count)"
    $findings | ForEach-Object { Write-Host ("[{0}] {1} @ {2} | {3}" -f $_.severity, $_.vuln_type, $_.endpoint_id, ($_.description.Substring(0,[Math]::Min(120,$_.description.Length)))) }
} catch { Write-Host "findings error: $_" }

# 6. report
Write-Host "=== REPORT ==="
try {
    $report = Invoke-RestMethod -Uri "http://127.0.0.1:7788/api/tasks/$taskId/report" -Method Get -TimeoutSec 10
    Write-Host "report format=$($report.format) template=$($report.template_id)"
    $c = $report.content
    if ($c.Length -gt 4000) { $c = $c.Substring(0,4000) }
    Write-Host $c
} catch { Write-Host "no report: $_" }

# 7. recent events tail
Write-Host "=== EVENTS (last) ==="
try {
    $evts = Invoke-RestMethod -Uri "http://127.0.0.1:7788/api/tasks/$taskId/events?include_thinking=false&include_tool_calls=true" -Method Get -TimeoutSec 10
    $evts | Select-Object -Last 15 | ForEach-Object { Write-Host ("[{0}] {1}/{2}: {3}" -f $_.sequence, $_.phase, $_.event_type, $_.message) }
} catch { Write-Host "events error: $_" }

# cleanup
Stop-Job $job -ErrorAction SilentlyContinue
Remove-Job $job -ErrorAction SilentlyContinue
Write-Host "DONE"