param(
    [int]$Port = 8080
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$exe = Join-Path $root "guardpay-server.exe"
$src = Join-Path $root "backend\Server.cs"

if (-not (Test-Path $exe) -or ((Get-Item $src).LastWriteTime -gt (Get-Item $exe).LastWriteTime)) {
    & (Join-Path $root "build.ps1")
}

Write-Host ""
Write-Host "Starting GuardPay Purchase Approval & Security Server on http://localhost:$Port" -ForegroundColor Green
Write-Host "  GuardPay App:       http://localhost:$Port/" -ForegroundColor Cyan
Write-Host "  Merchant Simulator: http://localhost:$Port/simulator.html" -ForegroundColor Cyan
Write-Host "  Press Ctrl+C to stop." -ForegroundColor DarkGray
Write-Host ""

& $exe $Port $root
