param(
    [switch]$OneDir
)

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

Write-Host "Installing build dependencies..." -ForegroundColor Cyan
python -m pip install -r requirements-build.txt

if ($OneDir) {
    $env:SCANIX_ONEDIR = "1"
} else {
    $env:SCANIX_ONEDIR = "0"
}

Write-Host "Building the SCANIX terminal application..." -ForegroundColor Cyan
python -m PyInstaller --noconfirm --clean sitecheck.spec

if ($OneDir) {
    Write-Host "Built: dist\scanix\scanix.exe" -ForegroundColor Green
    $artifactDir = "dist\scanix"
} else {
    Write-Host "Built: dist\scanix.exe" -ForegroundColor Green
    $artifactDir = "dist"
}

foreach ($doc in @("README.md")) {
    if (Test-Path $doc) {
        Copy-Item $doc (Join-Path $artifactDir $doc) -Force
    }
}

Write-Host "Run it with: scanix https://your-site.com" -ForegroundColor Yellow
Write-Host "Reports are written to .\reports by default." -ForegroundColor Yellow
