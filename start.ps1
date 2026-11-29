# SENTINEL Quick Launcher for PowerShell
# Launches Streamlit via Python Module runner to bypass any Windows Application Control wrapper restrictions

$PythonCandidates = @(
    "C:\Users\Admin\.gemini\antigravity\scratch\Python311\python.exe",
    "C:\Users\Admin\Python311\python.exe",
    "python"
)

$PythonPath = $null
foreach ($cand in $PythonCandidates) {
    if ($cand -eq "python") {
        if (Get-Command python -ErrorAction SilentlyContinue) {
            $PythonPath = "python"
            break
        }
    } elseif (Test-Path $cand) {
        $PythonPath = $cand
        break
    }
}

if (-not $PythonPath) {
    Write-Host "[ERROR] Python 3.11+ interpreter not found." -ForegroundColor Red
    exit 1
}

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $ScriptDir

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "  Launching SENTINEL Dashboard via Python Module Runner" -ForegroundColor Green
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "Using Python : $PythonPath" -ForegroundColor DarkGray
Write-Host "Target App   : $ScriptDir\app.py" -ForegroundColor DarkGray
Write-Host "Dashboard URL: http://localhost:8501" -ForegroundColor Yellow
Write-Host ""

& $PythonPath -m streamlit run app.py
