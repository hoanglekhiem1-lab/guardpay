$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$csc = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
$src = Join-Path $root "backend\Server.cs"
$out = Join-Path $root "guardpay-server.exe"

if (-not (Test-Path $csc)) {
    Write-Error "Could not find .NET C# compiler at $csc"
    exit 1
}

Write-Host "Building GuardPay Backend Server..." -ForegroundColor Cyan
& $csc /nologo /optimize+ /target:exe /out:$out `
    /r:System.dll `
    /r:System.Core.dll `
    /r:System.Web.Extensions.dll `
    $src

if ($LASTEXITCODE -ne 0) {
    Write-Error "Build failed with exit code $LASTEXITCODE"
    exit $LASTEXITCODE
}

Write-Host "Build succeeded: $out" -ForegroundColor Green
