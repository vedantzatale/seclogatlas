# Set up Python once using the commands in docs/DEMO.md.
# Run with -Mode Prepare to build without starting a server, or -Mode Api for FastAPI.
[CmdletBinding()]
param(
    [ValidateSet("Dashboard", "Api", "Prepare")]
    [string]$Mode = "Dashboard",
    [string]$Work,
    [string]$Python,
    [ValidateRange(0, 65535)]
    [int]$Port = 0,
    [switch]$Rebuild,
    [string]$Investigation,
    [switch]$Lanl,
    [string]$LanlStore,
    [string]$LanlBundle,
    [string]$LanlDataRoot
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot

function Get-AbsolutePath([string]$Path) {
    return $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
}

function Invoke-DemoPython([string]$Step, [string[]]$Arguments) {
    & $pythonExecutable @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$Step failed (Python exit code $LASTEXITCODE). See the output above."
    }
}

function Test-RunFiles([string]$Store, [string]$Run) {
    return (
        (Test-Path -LiteralPath (Join-Path $Store "events.sqlite") -PathType Leaf) -and
        (Test-Path -LiteralPath (Join-Path $Run "groups_B3.jsonl") -PathType Leaf) -and
        (Test-Path -LiteralPath (Join-Path $Run "signals.jsonl") -PathType Leaf)
    )
}

function Test-SyntheticData([string]$DataRoot) {
    foreach ($relativePath in @("dataset_manifest.json", "raw/auth.txt", "raw/proc.txt", "raw/flows.txt", "raw/dns.txt")) {
        if (-not (Test-Path -LiteralPath (Join-Path $DataRoot $relativePath) -PathType Leaf)) {
            return $false
        }
    }
    return $true
}

if ($Python) {
    $pythonExecutable = (Get-Command -Name $Python -CommandType Application -ErrorAction SilentlyContinue |
        Select-Object -First 1 -ExpandProperty Source)
} else {
    $pythonExecutable = Join-Path $root ".venv/Scripts/python.exe"
    if (-not (Test-Path -LiteralPath $pythonExecutable -PathType Leaf)) {
        $pythonExecutable = Join-Path $root ".venv/bin/python"
    }
}
if (-not $pythonExecutable -or -not (Test-Path -LiteralPath $pythonExecutable -PathType Leaf)) {
    throw "Demo Python was not found. Create .venv and install the dependencies using docs/DEMO.md, or pass -Python <python executable>."
}

if ($Investigation) {
    if ($Lanl -or $Rebuild -or $Work -or $Mode -eq "Prepare") {
        throw "Use -Investigation with Dashboard or Api and without -Lanl, -Rebuild or -Work."
    }
    $investigationRoot = Get-AbsolutePath $Investigation
    $store = Join-Path $investigationRoot "store"
    $run = Join-Path $investigationRoot "run"
    $dataRoot = Join-Path $investigationRoot "data"
    if (-not (Test-RunFiles $store $run) -or
        -not (Test-Path -LiteralPath (Join-Path $run "summary.json") -PathType Leaf) -or
        -not (Test-Path -LiteralPath (Join-Path $dataRoot "dataset_manifest.json") -PathType Leaf)) {
        throw "Investigation is incomplete at $investigationRoot. Run scripts/investigate_logs.py with a new output directory."
    }
} elseif ($Lanl) {
    if ($Rebuild -or $Mode -eq "Prepare" -or -not $LanlStore -or -not $LanlBundle) {
        throw "LANL mode requires an existing -LanlStore and -LanlBundle and supports Dashboard or Api. Use -LanlDataRoot to enable raw-line verification."
    }
    $store = Get-AbsolutePath $LanlStore
    $run = Get-AbsolutePath $LanlBundle
    $dataRoot = ""
    if ($LanlDataRoot) {
        $dataRoot = Get-AbsolutePath $LanlDataRoot
        if (-not (Test-Path -LiteralPath $dataRoot -PathType Container)) {
            throw "LANL raw data directory does not exist: $dataRoot"
        }
    }
    if (-not (Test-RunFiles $store $run)) {
        throw "LANL artifacts are incomplete. Check $store for events.sqlite and $run for groups_B3.jsonl and signals.jsonl."
    }
} else {
    $workDir = if ($Work) { Get-AbsolutePath $Work } else { Join-Path $root "outputs/seclog-atlas-demo" }
}

Push-Location -LiteralPath $root
try {
    $imports = "import pydantic, pandas, numpy, sklearn, yaml"
    if ($Mode -eq "Dashboard") { $imports += ", streamlit, altair" }
    if ($Mode -eq "Api") { $imports += ", fastapi, uvicorn" }
    Invoke-DemoPython "Dependency check; install the packages listed in docs/DEMO.md" @("-c", $imports)

    if (-not ($Lanl -or $Investigation)) {
        [System.IO.Directory]::CreateDirectory($workDir) | Out-Null
        $generation = $null
        $build = $false
        if (-not $Rebuild) {
            $generation = Get-ChildItem -LiteralPath $workDir -Directory -Filter "synthetic-seed7-*" |
                Where-Object {
                    (Test-Path -LiteralPath (Join-Path $_.FullName ".complete") -PathType Leaf) -and
                    (Test-SyntheticData (Join-Path $_.FullName "data")) -and
                    (Test-Path -LiteralPath (Join-Path $_.FullName "run/summary.json") -PathType Leaf) -and
                    (Test-RunFiles (Join-Path $_.FullName "store") (Join-Path $_.FullName "run"))
                } | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1
        }
        if (-not $generation) {
            $name = "synthetic-seed7-" + [Guid]::NewGuid().ToString("N")
            $generation = New-Item -ItemType Directory -Path (Join-Path $workDir $name)
            $build = $true
        }
        $dataRoot = Join-Path $generation.FullName "data"
        $store = Join-Path $generation.FullName "store"
        $run = Join-Path $generation.FullName "run"
        if ($build) {
            Write-Host "Preparing synthetic seed 7 in $($generation.FullName)"
            Invoke-DemoPython "Synthetic data generation" @("scripts/generate_demo_data.py", "--out", $dataRoot, "--seed", "7")
            Invoke-DemoPython "Synthetic log ingestion" @(
                "scripts/ingest.py", "--manifest", (Join-Path $dataRoot "dataset_manifest.json"),
                "--out", $store, "--labels", "--no-jsonl"
            )
            Invoke-DemoPython "Detection and case generation" @("scripts/run_baselines.py", "--store", $store, "--out", $run)
            New-Item -ItemType File -Path (Join-Path $generation.FullName ".complete") | Out-Null
        }
    }

    Write-Host "Store: $store"
    Write-Host "Run:   $run"
    if ($Mode -eq "Prepare") { return }

    if ($Mode -eq "Api") {
        if (-not $Port) { $Port = 8000 }
        $previousRun = $env:SECLOG_RUN
        $previousStore = $env:SECLOG_STORE
        $previousDsn = $env:SECLOG_PG_DSN
        try {
            $env:SECLOG_RUN = $run
            $env:SECLOG_STORE = $store
            $env:SECLOG_PG_DSN = $null
            Write-Host "API docs: http://127.0.0.1:$Port/docs (Ctrl+C to stop)"
            Invoke-DemoPython "FastAPI server" @(
                "-m", "uvicorn", "seclog_atlas.api.app:create_app_from_env", "--factory",
                "--host", "127.0.0.1", "--port", "$Port"
            )
        } finally {
            $env:SECLOG_RUN = $previousRun
            $env:SECLOG_STORE = $previousStore
            $env:SECLOG_PG_DSN = $previousDsn
        }
    } else {
        if (-not $Port) { $Port = if ($Lanl) { 8502 } else { 8501 } }
        Write-Host "Dashboard: http://127.0.0.1:$Port (Ctrl+C to stop)"
        $dashboardArgs = @(
            "-m", "streamlit", "run", "dashboard/app.py", "--server.headless", "true",
            "--server.address", "127.0.0.1", "--server.port", "$Port", "--browser.gatherUsageStats", "false",
            "--", "--store", $store, "--run", $run
        )
        if ($dataRoot) { $dashboardArgs += @("--data-root", $dataRoot) }
        Invoke-DemoPython "Streamlit server" $dashboardArgs
    }
} finally {
    Pop-Location
}
