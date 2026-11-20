$ErrorActionPreference = "Stop"
Set-Location "D:\Tools\AI\Aisast\audit-system"

$date = Get-Date -Format "yyyyMMdd"
$buildTime = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
$outDir = "dist"
$outZip = Join-Path $outDir "audit-system-$date.zip"

if (Test-Path $outZip) { Remove-Item $outZip -Force }
if (-not (Test-Path $outDir)) { New-Item -ItemType Directory -Path $outDir | Out-Null }

# 完全排除的目录名(任意层级命中即跳过)
$excludeDirs = @(
    '.git', '.venv', '.pytest_cache', 'node_modules', 'dist', '__pycache__', '.cursor',
    'audit_system-0.1.0', 'audit_system.egg-info', '_site', '_wheels', '.ruff_cache'
)
# data 下的运行时子目录,不进分发包
$excludeDataSub = @('logs', 'repos', 'decompiled', 'audit-sessions', 'reports', 'endpoints')
# 排除的文件名(真实密钥/运行时数据库/本地 LLM 配置)
$excludeFileNames = @('.env', 'audit.db', 'llm_configs.json')
# 排除的扩展名
$excludeExtensions = @('.pyc', '.lock')

function Get-ProjectVersion {
    $pyproject = Join-Path (Get-Location) "pyproject.toml"
    if (-not (Test-Path $pyproject)) { return "unknown" }
    $line = Select-String -Path $pyproject -Pattern '^\s*version\s*=\s*"([^"]+)"' | Select-Object -First 1
    if ($line) { return $line.Matches.Groups[1].Value }
    return "unknown"
}

function Get-GitInfo {
    $commit = ""
    $branch = ""
    try {
        $commit = (git rev-parse --short HEAD 2>$null)
        $branch = (git rev-parse --abbrev-ref HEAD 2>$null)
    } catch { }
    return @{ commit = $commit; branch = $branch }
}

function Add-ZipTextEntry($zip, $entryName, $content) {
    $entry = $zip.CreateEntry($entryName, [System.IO.Compression.CompressionLevel]::Optimal)
    $stream = $entry.Open()
    $writer = New-Object System.IO.StreamWriter($stream, [System.Text.UTF8Encoding]::new($false))
    $writer.Write($content)
    $writer.Close()
    $stream.Close()
}

$llmConfigsExample = @'
{
  "version": 1,
  "active_key": "model_1",
  "models": {
    "model_1": {
      "provider": "openai",
      "base_url": "https://api.deepseek.com/v1",
      "api_key": "sk-your-key",
      "model": "deepseek-chat",
      "name": "DeepSeek",
      "enabled": true,
      "thinking_mode": false
    }
  }
}
'@.Trim()

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$root = (Get-Location).Path
$zip = [System.IO.Compression.ZipFile]::Open($outZip, [System.IO.Compression.ZipArchiveMode]::Create)

try {
    $files = Get-ChildItem -Path $root -Recurse -File -Force | Where-Object {
        $rel = $_.FullName.Substring($root.Length + 1)
        $parts = $rel -split '\\'

        $skip = $false
        foreach ($seg in $parts) {
            if ($excludeDirs -contains $seg) { $skip = $true; break }
        }
        if ($skip) { return $false }

        if ($parts[0] -eq 'data' -and $parts.Count -gt 1 -and ($excludeDataSub -contains $parts[1])) { return $false }
        if ($excludeFileNames -contains $_.Name) { return $false }
        if ($excludeExtensions -contains $_.Extension) { return $false }
        if ($_.Name -like 'tmp_*.json') { return $false }

        return $true
    }

    $count = 0
    foreach ($f in $files) {
        $rel = $f.FullName.Substring($root.Length + 1)
        [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
            $zip, $f.FullName, $rel, [System.IO.Compression.CompressionLevel]::Optimal
        ) | Out-Null
        $count++
    }

    Add-ZipTextEntry $zip "data/llm_configs.example.json" $llmConfigsExample
    $count++

    $version = Get-ProjectVersion
    $git = Get-GitInfo
    $packInfo = @{
        project = "audit-system"
        version = $version
        build_date = $date
        build_time = $buildTime
        git_commit = $git.commit
        git_branch = $git.branch
        python_version = (python --version 2>&1 | Out-String).Trim()
        packed_files = $count
        excluded = @{
            dirs = $excludeDirs
            data_subdirs = $excludeDataSub
            files = $excludeFileNames
        }
        deploy_docs = @(
            "README.md",
            "QUICKSTART.md",
            "docs/DEPLOY.md",
            "docs/ARCHITECTURE.md",
            ".env.example",
            "data/llm_configs.example.json"
        )
        quick_start = @(
            "1. 解压后复制 .env.example 为 .env 并填写数据库/LLM 配置",
            "2. 复制 data/llm_configs.example.json 为 data/llm_configs.json 并填写 API Key",
            "3. pip install -e .  或 pip install dist/audit_system-*.whl (若已构建)",
            "4. python start.py  启动 Web(7788) + Worker"
        )
    } | ConvertTo-Json -Depth 6
    Add-ZipTextEntry $zip "PACK_INFO.json" $packInfo
    $count++

    $packReadme = @"
audit-system 分发包
==================
版本: $version
构建: $buildTime
Git: $($git.branch) @ $($git.commit)

首次部署请阅读:
- PACK_INFO.json (构建与部署清单)
- docs/DEPLOY.md
- QUICKSTART.md

LLM 配置: 将 data/llm_configs.example.json 复制为 data/llm_configs.json 后填写密钥。
环境变量: 将 .env.example 复制为 .env 后填写 AGENT_DATABASE_URL 等。
"@.Trim()
    Add-ZipTextEntry $zip "PACK_README.txt" $packReadme
    $count++

    Write-Host "Packed $count files -> $outZip"
}
finally {
    $zip.Dispose()
}

$size = (Get-Item $outZip).Length
Write-Host ("Size: {0:N0} bytes ({1:N2} MB)" -f $size, ($size / 1MB))
