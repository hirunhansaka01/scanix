param(
    [string]$Tag = "latest",
    [string]$Otp = ""
)

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

if (-not (Test-Path "dist\scanix.exe")) {
    throw "dist\scanix.exe is missing. Run build_exe.ps1 first."
}

npm whoami *> $null
if ($LASTEXITCODE -ne 0) {
    Write-Host "Not logged in to npm." -ForegroundColor Yellow
    Write-Host "Run: npm login" -ForegroundColor Yellow
    Write-Host "Then run this script again." -ForegroundColor Yellow
    exit 1
}

Copy-Item "dist\scanix.exe" "npm\vendor\scanix.exe" -Force

Push-Location npm
try {
    if ($Otp) {
        npm publish --access public --tag $Tag --otp $Otp
    } else {
        npm publish --access public --tag $Tag
    }
    if ($LASTEXITCODE -ne 0) {
        throw "npm publish failed with exit code $LASTEXITCODE."
    }
} finally {
    Pop-Location
}
