# One-command demonstration: ingest the demo dataset, run detection + evaluation, open the dashboard.
#   powershell -ExecutionPolicy Bypass -File scripts\run_demo.ps1            # build (if needed) and launch
#   powershell -ExecutionPolicy Bypass -File scripts\run_demo.ps1 -Rebuild   # rebuild from the raw logs
# For LANL, point the dashboard at its store and run directory instead:
#   .venv\Scripts\streamlit run dashboard\app.py -- --store <store> --run <run>
#   powershell -ExecutionPolicy Bypass -File scripts\run_demo.ps1 -Lanl      # real LANL cases on port 8502
param([string]$Work = "E:\seclog\work\demo", [switch]$Rebuild, [switch]$Lanl,
      [string]$LanlStore = "E:\seclog\work\lanl-d11-13\store", [string]$LanlBundle = "E:\seclog\work\lanl-d11-13\bundle")

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$py = Join-Path $root ".venv\Scripts\python.exe"
Set-Location $root

if ($Lanl) {
    if (-not (Test-Path "$LanlBundle\groups_B3.jsonl")) { throw "No LANL bundle at $LanlBundle; run scripts\export_cases.py first" }
    Write-Host "LANL dashboard: http://localhost:8502  (Ctrl+C to stop)"
    Start-Job { Start-Sleep 4; Start-Process "http://localhost:8502" } | Out-Null
    & $py -m streamlit run dashboard\app.py --server.headless true --server.address localhost --server.port 8502 `
        --browser.gatherUsageStats false -- --store $LanlStore --run $LanlBundle
    exit
}

if ($Rebuild -or -not (Test-Path "$Work\run\groups_B3.jsonl")) {
    if (Test-Path $Work) { Remove-Item -Recurse -Force $Work }
    & $py scripts\ingest.py --manifest data\demo\dataset_manifest.json --out "$Work\store" --labels --no-jsonl
    if ($LASTEXITCODE -ne 0) { throw "ingest failed" }
    & $py scripts\run_baselines.py --store "$Work\store" --out "$Work\run"
    if ($LASTEXITCODE -ne 0) { throw "run_baselines failed" }
}
Write-Host "Dashboard: http://localhost:8501  (Ctrl+C to stop)"
Start-Job { Start-Sleep 4; Start-Process "http://localhost:8501" } | Out-Null
& $py -m streamlit run dashboard\app.py --server.headless true --server.address localhost --browser.gatherUsageStats false `
    -- --store "$Work\store" --run "$Work\run" --data-root "$root\data\demo"
