# 一键生成层评测：先单题预热缓存 -> workers 并行跑 -> 汇总准确率 + KVCache 命中率。
# 预热消除并发冷启动抢跑，使并行也能拿到 ~99% 暖态命中。
# 用法：
#   .\eval\run_eval_full.ps1                 # 全量，workers=4
#   .\eval\run_eval_full.ps1 -Limit 10       # 只跑前 10 题
#   .\eval\run_eval_full.ps1 -Workers 1      # 串行
param(
    [int]$Limit = 0,
    [int]$Workers = 4,
    [string]$ResultsDir = "",
    [string]$Golden = "",
    [string]$LogPath = ""
)
$ErrorActionPreference = "Stop"
$EvalDir = $PSScriptRoot
$MainRoot = Split-Path $EvalDir -Parent
$Py = if ($env:SECPILOT_PY) { $env:SECPILOT_PY } else { Join-Path $MainRoot ".venv\Scripts\python.exe" }
if (-not $LogPath) { $LogPath = Join-Path $MainRoot "data\export\logs\main_app.log" }
if (-not $Golden) { $Golden = Join-Path $EvalDir "golden_set.jsonl" }
if (-not $ResultsDir) { $ResultsDir = Join-Path $EvalDir "results_full" }
$WarmDir = "$ResultsDir`_warm"
$Runner = Join-Path $EvalDir "run_eval.py"
$Summary = Join-Path $EvalDir "summarize_run.py"
$env:PYTHONIOENCODING = "utf-8"

Write-Host "[1/3] 预热缓存（单题串行）…" -ForegroundColor Cyan
& $Py $Runner --layer generation --golden $Golden --limit 1 --workers 1 --results-dir $WarmDir | Out-Host

$skip = 0
if (Test-Path -LiteralPath $LogPath) {
    $skip = (Get-Content -LiteralPath $LogPath | Measure-Object -Line).Lines
}

Write-Host "[2/3] 正式评测（workers=$Workers$(if($Limit -gt 0){", limit=$Limit"})）…" -ForegroundColor Cyan
$fullArgs = @($Runner, "--layer", "generation", "--golden", $Golden, "--workers", $Workers, "--results-dir", $ResultsDir)
if ($Limit -gt 0) { $fullArgs += @("--limit", $Limit) }
& $Py @fullArgs | Out-Host

Write-Host "[3/3] 汇总…" -ForegroundColor Cyan
& $Py $Summary --results-dir $ResultsDir --log $LogPath --skip $skip | Out-Host
Write-Host "结果目录：$ResultsDir" -ForegroundColor Green