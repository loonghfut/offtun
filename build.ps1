param(
    [switch]$SkipC,
    [switch]$SkipCSharp,
    [string]$OutDir = ""
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Dist = if ([string]::IsNullOrWhiteSpace($OutDir)) { Join-Path $Root "dist" } else { $OutDir }
New-Item -ItemType Directory -Force -Path $Dist | Out-Null

function Move-AsideIfLocked([string]$Path) {
    if (-not (Test-Path $Path)) { return }
    try {
        $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
        $fs.Close()
    } catch {
        $old = "$Path.old"
        Remove-Item $old -Force -ErrorAction SilentlyContinue
        if (Test-Path $old) {
            $old = "$Path.$(Get-Date -Format 'HHmmss').old"
        }
        Write-Host "  Note: $(Split-Path -Leaf $Path) is in use; staging replacement (old -> $(Split-Path -Leaf $old))" -ForegroundColor Yellow
        Move-Item -Path $Path -Destination $old -Force
    }
}

function Find-Zig {
    $localTools = Join-Path $Root ".tools"
    if (Test-Path $localTools) {
        $foundLocal = Get-ChildItem $localTools -Filter "zig.exe" -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($foundLocal) { return $foundLocal.FullName }
    }
    $cmd = Get-Command zig -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $candidates = @(
        (Join-Path $env:LOCALAPPDATA "Programs\zig\zig.exe")
    )
    foreach ($c in $candidates) {
        if (Test-Path $c) { return $c }
    }
    $found = Get-ChildItem (Join-Path $env:LOCALAPPDATA "Programs\zig") -Filter "zig.exe" -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($found) { return $found.FullName }
    return $null
}

if (-not $SkipC) {
    $zig = Find-Zig
    if (-not $zig) {
        throw "zig.exe not found! Install Zig or place it in .tools\zig\zig.exe"
    }
    $zigGlobal = Join-Path $Root ".tools\zig-global"
    $zigLocal = Join-Path $Root ".tools\zig-local"
    New-Item -ItemType Directory -Force -Path $zigGlobal, $zigLocal | Out-Null
    $env:ZIG_GLOBAL_CACHE_DIR = $zigGlobal
    $env:ZIG_LOCAL_CACHE_DIR = $zigLocal

    Write-Host "[1/5] Building offtun_hook64.dll via $zig ..." -ForegroundColor Cyan
    $hookSrc = Join-Path $Root "src\hook\hook.c"
    $outHook64 = Join-Path $Dist "offtun_hook64.dll"
    Move-AsideIfLocked $outHook64
    & $zig cc -target x86_64-windows-gnu -shared -std=c11 -Os -Wall -Wextra `
        -Wno-unused-function -DUNICODE -D_UNICODE `
        $hookSrc -lws2_32 -lkernel32 `
        -o $outHook64
    if ($LASTEXITCODE -ne 0) { throw "Failed to build offtun_hook64.dll" }

    Write-Host "[2/5] Building offtun_hook32.dll via $zig ..." -ForegroundColor Cyan
    $outHook32 = Join-Path $Dist "offtun_hook32.dll"
    Move-AsideIfLocked $outHook32
    & $zig cc -target x86-windows-gnu -shared -std=c11 -Os -Wall -Wextra `
        -Wno-unused-function -DUNICODE -D_UNICODE `
        $hookSrc -lws2_32 -lkernel32 `
        -o $outHook32
    if ($LASTEXITCODE -ne 0) { throw "Failed to build offtun_hook32.dll" }

    Write-Host "[3/5] Building offtun_inject32.exe (WoW64 helper) via $zig ..." -ForegroundColor Cyan
    $inj32Src = Join-Path $Root "src\hook\inject32.c"
    $outInj32 = Join-Path $Dist "offtun_inject32.exe"
    Move-AsideIfLocked $outInj32
    & $zig cc -target x86-windows-gnu -Os -municode -DUNICODE -D_UNICODE `
        $inj32Src -lkernel32 `
        -o $outInj32
    if ($LASTEXITCODE -ne 0) { throw "Failed to build offtun_inject32.exe" }
}

if (-not $SkipCSharp) {
    $csc = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
    if (-not (Test-Path $csc)) {
        throw "Built-in .NET Framework 4.x csc.exe not found at $csc"
    }

    $csFiles = @(
        (Join-Path $Root "src\app\Config.cs"),
        (Join-Path $Root "src\app\SystemProxy.cs"),
        (Join-Path $Root "src\app\SharedMap.cs"),
        (Join-Path $Root "src\app\ProxyBridge.cs"),
        (Join-Path $Root "src\app\Injector.cs"),
        (Join-Path $Root "src\app\MainForm.cs"),
        (Join-Path $Root "src\app\TrayApp.cs"),
        (Join-Path $Root "src\app\Program.cs")
    )

    $refs = @(
        "/r:System.dll",
        "/r:System.Core.dll",
        "/r:System.Drawing.dll",
        "/r:System.Windows.Forms.dll",
        "/r:System.Web.Extensions.dll"
    )

    Write-Host "[4/5] Building offtun.exe (CLI + Tray) ..." -ForegroundColor Cyan
    $outCli = Join-Path $Dist "offtun.exe"
    Move-AsideIfLocked $outCli
    & $csc /nologo /optimize+ /unsafe+ /platform:x64 /target:exe `
        "/out:$outCli" @refs @csFiles
    if ($LASTEXITCODE -ne 0) { throw "Failed to build offtun.exe" }

    Write-Host "[5/5] Building offtun-tray.exe (Windowless Tray) ..." -ForegroundColor Cyan
    $outTray = Join-Path $Dist "offtun-tray.exe"
    Move-AsideIfLocked $outTray
    & $csc /nologo /optimize+ /unsafe+ /platform:x64 /target:winexe `
        "/out:$outTray" @refs @csFiles
    if ($LASTEXITCODE -ne 0) { throw "Failed to build offtun-tray.exe" }
}

# Remove intermediate debug symbols/import libs and unlocked .old backups from dist
Remove-Item (Join-Path $Dist "*.pdb"), (Join-Path $Dist "*.lib"), (Join-Path $Dist "*.old") -ErrorAction SilentlyContinue

Write-Host "Build completed successfully! Artifacts in $Dist" -ForegroundColor Green
Get-ChildItem $Dist | Format-Table Name, Length, LastWriteTime
