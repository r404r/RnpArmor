# Build Windows x64 portable outputs in staged mode:
#   -Stage fetch-deps   : download/checksum/extract Botan/json-c/zlib/bzip2 sources
#   -Stage botan        : build/install minimized static Botan into out/deps
#   -Stage small-deps   : build/install json-c/zlib/bzip2 + cache dependency licenses
#   -Stage deps         : fetch-deps -> botan -> small-deps
#   -Stage rnp          : source-build librnp into out/lib (fallback)
#   -Stage prebuilt-rnp : download the pinned rnp_windows_portable zip into out/lib
#   -Stage package      : build rnparmor.exe, run tests/smoke, package zip/report
#   -Stage all          : deps -> rnp -> package (source fallback)
# CI calls prebuilt-rnp, then package. Source stages stay callable.
param(
    [string]$Version = "dev",
    [ValidateSet("all", "deps", "fetch-deps", "botan", "small-deps", "rnp", "prebuilt-rnp", "package")]
    [string]$Stage = "all"
)

$ErrorActionPreference = "Stop"
$PSNativeCommandUseErrorActionPreference = $true

function Log([string]$Message) {
    Write-Host ("[{0}] {1}" -f (Get-Date -Format "HH:mm:ss"), $Message)
}

function Sanitize-Annotation([string]$Text) {
    if ($null -eq $Text) { return "" }
    return ($Text -replace '[\r\n]+', ' | ')
}

function Emit-Notice([string]$Title, [string]$Message) {
    if ($env:GITHUB_ACTIONS -eq "true") {
        Write-Host ("::notice title={0}::{1}" -f (Sanitize-Annotation $Title), (Sanitize-Annotation $Message))
    }
}

function Emit-Error([string]$Title, [string]$Message) {
    if ($env:GITHUB_ACTIONS -eq "true") {
        Write-Host ("::error title={0}::{1}" -f (Sanitize-Annotation $Title), (Sanitize-Annotation $Message))
    }
}

function Invoke-TimedStage([string]$Name, [scriptblock]$Body) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    Log "stage: $Name"
    & $Body
    $sw.Stop()
    Log (("stage: {0} done ({1}s)" -f $Name, [math]::Round($sw.Elapsed.TotalSeconds, 1)))
    Emit-Notice ("stage-{0}" -f $Name) ("done in {0}s" -f [math]::Round($sw.Elapsed.TotalSeconds, 1))
}

function Run([string]$File, [string[]]$CommandArgs) {
    Write-Host "+ $File $($CommandArgs -join ' ')"
    $prevNative = $PSNativeCommandUseErrorActionPreference
    $PSNativeCommandUseErrorActionPreference = $false
    $tail = New-Object System.Collections.Generic.List[string]
    try {
        & $File @CommandArgs 2>&1 | ForEach-Object {
            $line = $_.ToString()
            Write-Host $line
            $trim = $line.Trim()
            if ($trim.Length -gt 0) {
                $tail.Add($trim)
                if ($tail.Count -gt 15) { $tail.RemoveAt(0) }
            }
        }
        $code = $LASTEXITCODE
    } finally {
        $PSNativeCommandUseErrorActionPreference = $prevNative
    }

    if ($code -ne 0) {
        $take = [Math]::Min(5, $CommandArgs.Count)
        $headArgs = if ($take -gt 0) { ($CommandArgs[0..($take - 1)] -join ' ') } else { "" }
        $ctx = if ($tail.Count -gt 0) { ($tail -join ' | ') } else { "no output" }
        throw "$File $headArgs exited $code :: $ctx"
    }
}

function Get-Hash([string]$Path, [string]$Algo) {
    return (Get-FileHash -Algorithm $Algo -LiteralPath $Path).Hash.ToLower()
}

function To-CMakePath([string]$Path) {
    return ($Path -replace '\\', '/')
}

function New-MyGoFileHoverMod([string]$Go, [string]$SourceRoot, [string]$BuildRoot) {
    $module = & $Go mod download -json "github.com/egoist/mygo" | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0 -or $module.Version -ne "v0.10.0" -or -not $module.Dir) {
        throw "The drag path patch requires the pinned MyGo v0.10.0 source."
    }
    $stage = Join-Path $BuildRoot "mygo-file-hover"
    if (Test-Path -LiteralPath $stage) {
        Remove-Item -LiteralPath $stage -Recurse -Force
    }
    New-Item -ItemType Directory -Path $stage | Out-Null
    $copy = Join-Path $stage "source"
    $mod = Join-Path $stage "build.mod"
    Copy-Item -LiteralPath $module.Dir -Destination $copy -Recurse
    Get-ChildItem -LiteralPath $copy -Recurse -File | ForEach-Object { $_.IsReadOnly = $false }
    Copy-Item -LiteralPath (Join-Path $SourceRoot "go.mod") -Destination $mod
    Copy-Item -LiteralPath (Join-Path $SourceRoot "go.sum") -Destination (Join-Path $stage "build.sum")
    $patch = Join-Path $SourceRoot "third_party\patches\mygo-v0.10.0-file-drag-paths.patch"
    Run "git.exe" @("-C", $copy, "init", "-q")
    Run "git.exe" @("-C", $copy, "apply", "--whitespace=error-all", $patch)
    Run $Go @("mod", "edit", "-modfile=$mod", "-replace=github.com/egoist/mygo=$copy")
    return $mod
}

function Get-Pinned([string]$Url, [string]$Dest, [string]$Sha256, [string]$Sha512) {
    if (-not (Test-Path -LiteralPath $Dest)) {
        Log "download $Url"
        Run "curl.exe" @(
            "-fsSL",
            "--retry", "3",
            "--connect-timeout", "30",
            "--max-time", "300",
            "-o", $Dest,
            $Url
        )
    }
    if ($Sha256) {
        $got = Get-Hash $Dest "SHA256"
        if ($got -ne $Sha256.ToLower()) { throw "sha256 mismatch for $Dest : $got" }
    }
    if ($Sha512) {
        $got = Get-Hash $Dest "SHA512"
        if ($got -ne $Sha512.ToLower()) { throw "sha512 mismatch for $Dest : $got" }
    }
}

function Import-VcVars {
    if (Get-Command cl.exe -ErrorAction SilentlyContinue) {
        $vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
        if (Test-Path $vswhere) {
            return (& $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath)
        }
        return ""
    }

    $vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
    if (-not (Test-Path $vswhere)) { throw "vswhere.exe is missing" }
    $vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if (-not $vs) { throw "Visual Studio C++ toolset not found" }

    $bat = Join-Path $vs "VC\Auxiliary\Build\vcvars64.bat"
    Log "vcvars $bat"
    $lines = cmd /c "`"$bat`" >nul && set"
    foreach ($line in $lines) {
        $pair = $line -split "=", 2
        if ($pair.Count -eq 2) {
            Set-Item -Path "Env:$($pair[0])" -Value $pair[1]
        }
    }
    if (-not (Get-Command cl.exe -ErrorAction SilentlyContinue)) {
        throw "cl.exe is not on PATH after vcvars64"
    }
    return $vs
}

function Find-Ninja([string]$VsRoot) {
    $cmd = Get-Command ninja.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }

    if ($VsRoot) {
        $known = Join-Path $VsRoot "Common7\IDE\CommonExtensions\Microsoft\CMake\Ninja\ninja.exe"
        if (Test-Path $known) { return $known }
    }
    return $null
}

function Resolve-Python {
    $candidates = @()
    foreach ($name in @("python.exe", "py.exe")) {
        $cmds = Get-Command $name -All -ErrorAction SilentlyContinue
        foreach ($c in $cmds) {
            if ($c.Source) { $candidates += $c.Source }
        }
    }

    $ordered = @()
    foreach ($p in $candidates) {
        if ($ordered -notcontains $p) { $ordered += $p }
    }

    foreach ($p in $ordered) {
        if ($p -match "\\WindowsApps\\") {
            continue
        }

        try {
            $out = & $p "--version" 2>&1
            $code = $LASTEXITCODE
            $text = ($out | Out-String).Trim()
            if ($code -eq 0 -and $text -match '^Python 3\.') {
                return $p
            }
        } catch {
            continue
        }
    }

    return $null
}

function Extract-TarWithPython([string]$ArchivePath, [string]$Destination) {
    $pyCode = @"
import pathlib
import sys
import tarfile

src = pathlib.Path(sys.argv[1])
dst = pathlib.Path(sys.argv[2])
dst.mkdir(parents=True, exist_ok=True)

with tarfile.open(src, 'r:*') as tf:
    kwargs = {}
    if sys.version_info >= (3, 12):
        kwargs['filter'] = 'data'
    try:
        tf.extractall(dst, **kwargs)
    except TypeError:
        tf.extractall(dst)
"@

    Run $py @("-c", $pyCode, $ArchivePath, $Destination)
}

function Parse-BotanModules([string]$ModuleFile) {
    if (-not (Test-Path -LiteralPath $ModuleFile)) {
        throw "Botan modules file missing: $ModuleFile"
    }

    $modules = @()
    foreach ($raw in (Get-Content -LiteralPath $ModuleFile)) {
        $line = ($raw -split "#", 2)[0].Trim()
        if (-not $line) { continue }
        if ($line -notmatch '^[a-z0-9_]+$') {
            throw "invalid Botan module token: '$line'"
        }
        $modules += $line
    }

    if ($modules.Count -eq 0) {
        throw "Botan modules file is empty after stripping comments"
    }

    $dup = $modules | Group-Object | Where-Object { $_.Count -gt 1 }
    if ($dup) {
        $names = ($dup | ForEach-Object { $_.Name }) -join ", "
        throw "duplicate Botan modules: $names"
    }

    return $modules
}

function Get-BotanLib([string]$BotanPrefix) {
    $libDir = Join-Path $BotanPrefix "lib"
    if (-not (Test-Path $libDir)) { return $null }
    return (Get-ChildItem -Path $libDir -Filter "*.lib" -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match "botan" } |
        Select-Object -First 1)
}

function Test-BotanReady([string]$BotanPrefix, [string]$ExpectedModulesHash) {
    $botanHeader = Join-Path $BotanPrefix "include\botan-3\botan\version.h"
    $botanLib = Get-BotanLib $BotanPrefix
    $botanStampPath = Join-Path $BotanPrefix ".modules-sha256"

    if (-not (Test-Path -LiteralPath $botanHeader)) { return $false }
    if (-not $botanLib) { return $false }
    if (-not (Test-Path -LiteralPath $botanStampPath)) { return $false }

    $gotHash = (Get-Content -LiteralPath $botanStampPath -ErrorAction SilentlyContinue | Out-String).Trim()
    return ($gotHash -eq $ExpectedModulesHash)
}

function Get-ZlibLib([string]$ZlibPrefix) {
    $libDir = Join-Path $ZlibPrefix "lib"
    if (-not (Test-Path $libDir)) { return $null }
    $libs = Get-ChildItem -Path $libDir -Filter "*.lib" -ErrorAction SilentlyContinue
    if (-not $libs) { return $null }

    foreach ($pat in @('^libz.*\.lib$', '^zlib.*\.lib$', '^z.*\.lib$')) {
        $hit = $libs | Where-Object { $_.Name -imatch $pat } | Select-Object -First 1
        if ($hit) { return $hit }
    }
    return $null
}

function Get-JsonCLib([string]$JsonPrefix) {
    $libDir = Join-Path $JsonPrefix "lib"
    if (-not (Test-Path $libDir)) { return $null }
    $libs = Get-ChildItem -Path $libDir -Filter "*.lib" -ErrorAction SilentlyContinue
    if (-not $libs) { return $null }

    foreach ($name in @('json-c.lib', 'json-c-static.lib')) {
        $hit = $libs | Where-Object { $_.Name -ieq $name } | Select-Object -First 1
        if ($hit) { return $hit }
    }
    return $null
}

function Test-DepsHot(
    [string]$DepsRoot,
    [string]$BotanPrefix,
    [string]$BotanModulesHash,
    [string]$JsonPrefix,
    [string]$ZlibPrefix,
    [string]$BzPrefix
) {
    $botanReady = Test-BotanReady -BotanPrefix $BotanPrefix -ExpectedModulesHash $BotanModulesHash
    $zlibLib = Get-ZlibLib $ZlibPrefix
    $jsonCLib = Get-JsonCLib $JsonPrefix

    $must = @(
        (Join-Path $BzPrefix "lib\bz2.lib"),
        (Join-Path $DepsRoot "dirent\include\dirent.h"),
        (Join-Path $DepsRoot "licenses\botan-license.txt"),
        (Join-Path $DepsRoot "licenses\dirent-LICENSE"),
        (Join-Path $DepsRoot "licenses\json-c-COPYING"),
        (Join-Path $DepsRoot "licenses\zlib-LICENSE"),
        (Join-Path $DepsRoot "licenses\bzip2-LICENSE")
    )

    foreach ($m in $must) {
        if (-not (Test-Path -LiteralPath $m)) { return $false }
    }
    if ((-not $botanReady) -or (-not $zlibLib) -or (-not $jsonCLib)) { return $false }
    return $true
}

function Resolve-LicensePath([string]$DepsLicensesDir, [string]$Name, [string]$Fallback) {
    $fromCache = Join-Path $DepsLicensesDir $Name
    if (Test-Path -LiteralPath $fromCache) { return $fromCache }
    if (Test-Path -LiteralPath $Fallback) { return $Fallback }
    throw "license file missing: $Name"
}

function Ensure-RnpSources(
    [string]$SrcRoot,
    [object]$Pins
) {
    Log "fetch rnp and sexpp"
    $rnpSrc = Join-Path $SrcRoot "rnp"
    if (-not (Test-Path (Join-Path $rnpSrc ".git"))) {
        Run "git.exe" @("clone", "--depth", "1", "--branch", "v0.18.1", "https://github.com/rnpgp/rnp.git", $rnpSrc)
    }
    $rnpHead = (& git.exe -C $rnpSrc rev-parse HEAD).Trim()
    if ($rnpHead -ne $Pins.rnp.commit) { throw "rnp HEAD mismatch: $rnpHead" }

    $sexpp = Join-Path $rnpSrc "src\libsexpp"
    if (-not (Test-Path (Join-Path $sexpp ".git"))) {
        if (Test-Path $sexpp) { Remove-Item -Recurse -Force $sexpp }
        Run "git.exe" @("clone", "https://github.com/rnpgp/sexpp.git", $sexpp)
    }
    Run "git.exe" @("-C", $sexpp, "fetch", "--depth", "1", "origin", $Pins.rnp.sexpp_commit)
    Run "git.exe" @("-C", $sexpp, "checkout", "--detach", "FETCH_HEAD")
    $sexppHead = (& git.exe -C $sexpp rev-parse HEAD).Trim()
    if ($sexppHead -ne $Pins.rnp.sexpp_commit) { throw "sexpp HEAD mismatch: $sexppHead" }

    return $rnpSrc
}

function Ensure-Extracted([string]$MarkerPath, [string]$ArchivePath) {
    if (-not (Test-Path -LiteralPath $MarkerPath)) {
        Extract-TarWithPython -ArchivePath $ArchivePath -Destination $src
    }
}

Log "build-windows.ps1 start, stage=$Stage, version=$Version"

$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location $root
$pins = Get-Content -Raw -Path (Join-Path $root "deps\pins.json") | ConvertFrom-Json
if ($pins.rnp.commit -ne "aad1892e4d8423398a0b973bd0a7e4544c359afc") { throw "rnp pin mismatch" }
if ($pins.rnp.do_not_use -notcontains "v0.18.0") { throw "v0.18.0 must stay rejected" }

if ($env:GITHUB_ACTIONS -eq "true") {
    try {
        Add-MpPreference -ExclusionPath $root -ErrorAction Stop
        Log "best-effort Defender exclusion added for: $root"
    } catch {
        Log "best-effort Defender exclusion skipped: $($_.Exception.Message)"
    }
}

$src = Join-Path $root "out\src"
$deps = Join-Path $root "out\deps"
$work = Join-Path $root "out\win-build"
$dist = Join-Path $root "out\dist\rnparmor-windows-amd64"
$zip = Join-Path $root "out\rnparmor-windows-amd64.zip"
$report = Join-Path $root "out\windows-report.txt"
$rnpDllDir = Join-Path $work "rnp-dll"
$rnpDllPath = Join-Path $rnpDllDir "rnp.dll"
New-Item -ItemType Directory -Force -Path $src, $deps, $work, $rnpDllDir | Out-Null

$vsRoot = Import-VcVars
$vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
if (-not $vsRoot -and (Test-Path $vswhere)) {
    $vsRoot = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
}
$ninja = Find-Ninja $vsRoot
$py = Resolve-Python
if ($py) { Log "python: $py" } else { Log "python: not found; source stages will fail without it" }
if ($ninja) { Log "ninja: $ninja" } else { Log "ninja: not found; source stages will fail without it" }

$toolchain = Join-Path $root "scripts\windows\msvc-mt.cmake"
$cmakeCommon = @(
    "-G", "Ninja",
    "-DCMAKE_MAKE_PROGRAM=$(To-CMakePath $ninja)",
    "-DCMAKE_C_COMPILER=cl.exe",
    "-DCMAKE_CXX_COMPILER=cl.exe",
    "-DCMAKE_POLICY_DEFAULT_CMP0091=NEW",
    "-DCMAKE_POLICY_VERSION_MINIMUM=3.5",
    "-DCMAKE_TOOLCHAIN_FILE=$(To-CMakePath $toolchain)",
    "-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded",
    "-DCMAKE_BUILD_TYPE=Release"
)

$botanTar = Join-Path $src "Botan-3.10.0.tar.xz"
$jsonTar = Join-Path $src "json-c-0.19.tar.gz"
$zlibTar = Join-Path $src "zlib-1.4.tar.gz"
$bzTar = Join-Path $src "bzip2-1.0.8.tar.gz"

$botanSrc = Join-Path $src "Botan-3.10.0"
$jsonSrc = Join-Path $src "json-c-0.19"
$zlibSrc = Join-Path $src "zlib-1.4"
$bzSrc = Join-Path $src "bzip2-1.0.8"

$botanPrefix = Join-Path $deps "botan"
$jsonPrefix = Join-Path $deps "json-c"
$zlibPrefix = Join-Path $deps "zlib"
$bzPrefix = Join-Path $deps "bzip2"
$direntSrcDir = Join-Path $src "dirent-1.24"
$direntHeaderSrc = Join-Path $direntSrcDir "dirent.h"
$direntLicenseSrc = Join-Path $direntSrcDir "LICENSE"
$direntPrefix = Join-Path $deps "dirent"
$direntInclude = Join-Path $direntPrefix "include"
$depsLicenses = Join-Path $deps "licenses"
$botanModulesFile = Join-Path $root "scripts\windows\botan3-modules.txt"
$botanModulesHash = Get-Hash $botanModulesFile "SHA256"
$botanStampPath = Join-Path $botanPrefix ".modules-sha256"

function Ensure-SourceTools {
    if (-not $py) { throw "Python 3 is required to extract/build dependencies" }
    if (-not $ninja) { throw "ninja.exe was not found; it is required for Windows dependency builds" }
}

function Get-SystemDllAllow {
    return @{
        "kernel32.dll" = $true; "kernelbase.dll" = $true; "ntdll.dll" = $true
        "user32.dll" = $true; "gdi32.dll" = $true; "gdiplus.dll" = $true
        "advapi32.dll" = $true; "shell32.dll" = $true; "shlwapi.dll" = $true
        "ole32.dll" = $true; "oleaut32.dll" = $true; "combase.dll" = $true
        "comdlg32.dll" = $true; "rpcrt4.dll" = $true; "sechost.dll" = $true
        "bcrypt.dll" = $true; "bcryptprimitives.dll" = $true; "crypt32.dll" = $true
        "ncrypt.dll" = $true; "ws2_32.dll" = $true; "wsock32.dll" = $true
        "iphlpapi.dll" = $true; "dnsapi.dll" = $true; "imm32.dll" = $true
        "userenv.dll" = $true; "version.dll" = $true; "winmm.dll" = $true
        "dwmapi.dll" = $true; "uxtheme.dll" = $true; "shcore.dll" = $true
        "d3d11.dll" = $true; "dxgi.dll" = $true; "d3dcompiler_47.dll" = $true
        "dwrite.dll" = $true; "d2d1.dll" = $true; "oleacc.dll" = $true
        "usp10.dll" = $true; "normaliz.dll" = $true; "psapi.dll" = $true
        "powrprof.dll" = $true; "setupapi.dll" = $true; "cfgmgr32.dll" = $true
        "hid.dll" = $true; "winhttp.dll" = $true; "secur32.dll" = $true
        "netapi32.dll" = $true; "mpr.dll" = $true; "wtsapi32.dll" = $true
        "propsys.dll" = $true; "msimg32.dll" = $true; "comctl32.dll" = $true
        "msvcrt.dll" = $true; "wintrust.dll" = $true; "imagehlp.dll" = $true
        "dbghelp.dll" = $true; "nsi.dll" = $true; "mswsock.dll" = $true
        "sspicli.dll" = $true; "profapi.dll" = $true; "cryptbase.dll" = $true
        "ucrtbase.dll" = $true; "winspool.drv" = $true; "avrt.dll" = $true
        "mmdevapi.dll" = $true; "wldp.dll" = $true
    }
}

function Test-SystemDll([string]$Name) {
    $key = $Name.ToLower()
    if ((Get-SystemDllAllow).ContainsKey($key)) { return $true }
    if ($key -like "api-ms-win-*" -or $key -like "ext-ms-*") { return $true }
    return $false
}

function Get-DumpbinImports([string]$Path) {
    if (-not (Get-Command dumpbin.exe -ErrorAction SilentlyContinue)) {
        throw "dumpbin.exe is missing; refusing to guess DLL dependencies"
    }
    $text = & dumpbin.exe /nologo /imports $Path | Out-String
    $names = New-Object System.Collections.Generic.List[string]
    foreach ($line in ($text -split "`r?`n")) {
        $t = $line.Trim()
        if ($t -match '^(?i)[A-Za-z0-9_.-]+\.(dll|drv)$') {
            [void]$names.Add($t.ToLower())
        }
    }
    return @{ Text = $text; Names = $names }
}

function Clear-PrebuiltStamp {
    $dir = Join-Path $root "out\prebuilt-rnp"
    if (Test-Path -LiteralPath $dir) {
        Remove-Item -Recurse -Force $dir
    }
}

function Publish-LibDlls([string[]]$Sources) {
    $libDir = Join-Path $root "out\lib"
    New-Item -ItemType Directory -Force -Path $libDir | Out-Null
    Get-ChildItem -LiteralPath $libDir -Filter "*.dll" -File -ErrorAction SilentlyContinue |
        Remove-Item -Force
    $sums = Join-Path $libDir "SHA256SUMS"
    if (Test-Path -LiteralPath $sums) { Remove-Item -LiteralPath $sums -Force }
    $copied = @()
    foreach ($src in $Sources) {
        $dest = Join-Path $libDir (Split-Path $src -Leaf)
        Copy-Item -LiteralPath $src -Destination $dest -Force
        $copied += $dest
    }
    $lines = @(foreach ($path in ($copied | Sort-Object { Split-Path $_ -Leaf })) {
        "{0}  {1}" -f (Get-Hash $path "SHA256"), (Split-Path $path -Leaf)
    })
    if ($lines.Count -lt 1) { throw "no DLLs to publish into out/lib" }
    Set-Content -LiteralPath $sums -Value ($lines -join "`n") -Encoding ascii
    $listed = Get-Content -LiteralPath $sums -Raw
    if ($listed -notmatch '(?im)^[0-9a-f]{64}  rnp\.dll\s*$') {
        throw "out/lib/SHA256SUMS does not list rnp.dll"
    }
}

function Copy-LicenseSet([string]$DestDir) {
    New-Item -ItemType Directory -Force -Path $DestDir | Out-Null
    $third = Join-Path $root "third_party\licenses"
    if (-not (Test-Path -LiteralPath $third)) { throw "third_party/licenses is missing" }
    foreach ($f in @(Get-ChildItem -LiteralPath $third -File)) {
        Copy-Item -LiteralPath $f.FullName -Destination (Join-Path $DestDir $f.Name) -Force
    }
    $pre = Join-Path $root "out\prebuilt-rnp\licenses"
    if (Test-Path -LiteralPath $pre) {
        foreach ($f in @(Get-ChildItem -LiteralPath $pre -File)) {
            $hit = @(Get-ChildItem -LiteralPath $DestDir -File) |
                Where-Object { $_.Name -ieq $f.Name } |
                Select-Object -First 1
            if ($hit -and ($hit.Name -cne $f.Name)) {
                Remove-Item -LiteralPath $hit.FullName -Force
            }
            Copy-Item -LiteralPath $f.FullName -Destination (Join-Path $DestDir $f.Name) -Force
        }
        return
    }
    Copy-Item (Resolve-LicensePath $depsLicenses "botan-license.txt" (Join-Path $botanSrc "license.txt")) (Join-Path $DestDir "botan-license.txt") -Force
    Copy-Item (Resolve-LicensePath $depsLicenses "dirent-LICENSE" $direntLicenseSrc) (Join-Path $DestDir "dirent-LICENSE") -Force
    Copy-Item (Resolve-LicensePath $depsLicenses "json-c-COPYING" (Join-Path $jsonSrc "COPYING")) (Join-Path $DestDir "json-c-COPYING") -Force
    Copy-Item (Resolve-LicensePath $depsLicenses "zlib-LICENSE" (Join-Path $zlibSrc "LICENSE")) (Join-Path $DestDir "zlib-LICENSE") -Force
    Copy-Item (Resolve-LicensePath $depsLicenses "bzip2-LICENSE" (Join-Path $bzSrc "LICENSE")) (Join-Path $DestDir "bzip2-LICENSE") -Force
}

function Build-PrebuiltRnp {
    $pin = $pins.rnp_windows_portable
    if (-not $pin) { throw "deps/pins.json missing rnp_windows_portable" }
    foreach ($name in @("repo", "tag", "commit", "url", "sha256")) {
        $val = [string]$pin.$name
        if ([string]::IsNullOrWhiteSpace($val)) { throw "rnp_windows_portable.$name is empty" }
    }
    $sha = ([string]$pin.sha256).ToLower()
    if ($sha -notmatch '^[0-9a-f]{64}$') { throw "rnp_windows_portable.sha256 is not 64 hex characters" }
    if (-not (Get-Command curl.exe -ErrorAction SilentlyContinue)) { throw "curl.exe is required to download the portable zip" }
    if (-not (Get-Command tar.exe -ErrorAction SilentlyContinue)) { throw "tar.exe is required to extract the portable zip" }

    $cacheDir = Join-Path $root "out\cache"
    New-Item -ItemType Directory -Force -Path $cacheDir | Out-Null
    $zipPath = Join-Path $cacheDir "rnp-windows-x64-portable.zip"
    if (Test-Path -LiteralPath $zipPath) {
        $got = Get-Hash $zipPath "SHA256"
        if ($got -ne $sha) {
            Log "cached portable zip hash mismatch ($got); downloading again"
            Remove-Item -LiteralPath $zipPath -Force
        } else {
            Log "reuse $zipPath"
        }
    }
    if (-not (Test-Path -LiteralPath $zipPath)) {
        Get-Pinned ([string]$pin.url) $zipPath $sha $null
    }

    $extract = Join-Path $work "rnp-windows-portable"
    if (Test-Path -LiteralPath $extract) { Remove-Item -Recurse -Force $extract }
    New-Item -ItemType Directory -Force -Path $extract | Out-Null
    Run "tar.exe" @("-xf", $zipPath, "-C", $extract)
    $top = Join-Path $extract "rnp-windows-x64-portable"
    if (-not (Test-Path -LiteralPath $top -PathType Container)) {
        throw "portable zip missing top directory rnp-windows-x64-portable"
    }

    $required = @(
        "rnp.dll",
        "botan-3.dll",
        "bz2.dll",
        "libz.dll",
        "MSVCP140.dll",
        "VCRUNTIME140.dll",
        "VCRUNTIME140_1.dll"
    )
    foreach ($dllName in $required) {
        if (-not (Test-Path -LiteralPath (Join-Path $top $dllName) -PathType Leaf)) {
            throw "portable zip missing $dllName"
        }
    }
    $licenseNames = @(
        "RNP-LICENSE.md",
        "RNP-LICENSE-OCB.md",
        "sexpp-LICENSE.md",
        "vcpkg-botan.txt",
        "vcpkg-bzip2.txt",
        "vcpkg-zlib.txt",
        "vcpkg-dirent.txt",
        "vcpkg-getopt-win32.txt",
        "nlohmann-json-MIT.txt",
        "msvc-runtime-license.txt"
    )
    $licSrc = Join-Path $top "licenses"
    if (-not (Test-Path -LiteralPath $licSrc -PathType Container)) {
        throw "portable zip missing licenses/"
    }
    foreach ($licName in $licenseNames) {
        if (-not (Test-Path -LiteralPath (Join-Path $licSrc $licName) -PathType Leaf)) {
            throw "portable zip licenses missing $licName"
        }
    }

    $rnpDll = Join-Path $top "rnp.dll"
    $imports = Get-DumpbinImports $rnpDll
    $sources = @()
    foreach ($dllName in $required) { $sources += (Join-Path $top $dllName) }
    $wantGetopt = $false
    foreach ($imp in $imports.Names) {
        if ($imp -eq "getopt.dll") { $wantGetopt = $true }
    }
    if ($wantGetopt) {
        $getopt = Join-Path $top "getopt.dll"
        if (-not (Test-Path -LiteralPath $getopt -PathType Leaf)) {
            throw "rnp.dll imports getopt.dll but the zip does not contain it"
        }
        $sources += $getopt
        Log "rnp.dll imports getopt.dll; including it"
    } else {
        Log "rnp.dll does not import getopt.dll; leaving it out"
    }

    $staged = @{}
    foreach ($src in $sources) {
        $leaf = (Split-Path $src -Leaf).ToLower()
        if ($leaf -eq "rnp.exe" -or $leaf -eq "rnpkeys.exe" -or $leaf -eq "readme.txt") {
            throw "refusing to stage $leaf"
        }
        $staged[$leaf] = $true
    }
    foreach ($imp in $imports.Names) {
        if (Test-SystemDll $imp) { continue }
        if ($staged.ContainsKey($imp)) { continue }
        throw "rnp.dll imports $imp, which is not a system DLL and is not staged from the portable zip"
    }

    Publish-LibDlls $sources

    $stamp = Join-Path $root "out\prebuilt-rnp"
    if (Test-Path -LiteralPath $stamp) { Remove-Item -Recurse -Force $stamp }
    $stampLic = Join-Path $stamp "licenses"
    New-Item -ItemType Directory -Force -Path $stampLic | Out-Null
    foreach ($f in @(Get-ChildItem -LiteralPath $licSrc -File)) {
        Copy-Item -LiteralPath $f.FullName -Destination (Join-Path $stampLic $f.Name) -Force
    }
    $dllList = (($sources | ForEach-Object { Split-Path $_ -Leaf }) | Sort-Object) -join ", "
@"
mode=prebuilt
repo=$($pin.repo)
tag=$($pin.tag)
commit=$($pin.commit)
url=$($pin.url)
sha256=$sha
dlls=$dllList
"@ | Set-Content -LiteralPath (Join-Path $stamp "source.txt") -Encoding ascii
    Log "prebuilt rnp staged from $($pin.tag) ($sha)"
}
function Build-FetchDeps {
    Ensure-SourceTools
    if (Test-DepsHot -DepsRoot $deps -BotanPrefix $botanPrefix -BotanModulesHash $botanModulesHash -JsonPrefix $jsonPrefix -ZlibPrefix $zlibPrefix -BzPrefix $bzPrefix) {
        Log "deps hot cache hit: skip fetch-deps"
        return
    }

    Get-Pinned $pins.botan.tarball $botanTar $pins.botan.sha256 $null
    Get-Pinned $pins.json_c.tarball $jsonTar $pins.json_c.sha256 $null
    Get-Pinned $pins.zlib.tarball $zlibTar $pins.zlib.sha256 $null
    Get-Pinned $pins.bzip2.tarball $bzTar $pins.bzip2.sha256 $pins.bzip2.sha512
    New-Item -ItemType Directory -Force -Path $direntSrcDir | Out-Null
    Get-Pinned $pins.dirent.header_url $direntHeaderSrc $pins.dirent.header_sha256 $null
    Get-Pinned $pins.dirent.license_url $direntLicenseSrc $pins.dirent.license_sha256 $null

    Ensure-Extracted -MarkerPath (Join-Path $botanSrc "configure.py") -ArchivePath $botanTar
    Ensure-Extracted -MarkerPath (Join-Path $jsonSrc "CMakeLists.txt") -ArchivePath $jsonTar
    Ensure-Extracted -MarkerPath (Join-Path $zlibSrc "CMakeLists.txt") -ArchivePath $zlibTar
    Ensure-Extracted -MarkerPath (Join-Path $bzSrc "bzlib.c") -ArchivePath $bzTar
}

function Build-Botan {
    Ensure-SourceTools
    if (Test-BotanReady -BotanPrefix $botanPrefix -ExpectedModulesHash $botanModulesHash) {
        Log "botan cache hit with matching modules hash: skip botan"
        return
    }

    if (Test-Path -LiteralPath $botanPrefix) { Remove-Item -Recurse -Force $botanPrefix }
    $botanBuildDir = Join-Path $work "botan"
    if (Test-Path -LiteralPath $botanBuildDir) { Remove-Item -Recurse -Force $botanBuildDir }
    New-Item -ItemType Directory -Force -Path $botanPrefix | Out-Null

    Ensure-Extracted -MarkerPath (Join-Path $botanSrc "configure.py") -ArchivePath $botanTar

    $modules = Parse-BotanModules $botanModulesFile
    $botanModules = $modules -join ","
    Log "botan modules count: $($modules.Count)"

    $botanArgs = @(
        (Join-Path $botanSrc "configure.py"),
        "--cc=msvc", "--os=windows", "--cpu=x86_64",
        "--prefix=$botanPrefix",
        "--build-targets=static",
        "--disable-shared-library",
        "--minimized-build",
        "--enable-modules=$botanModules",
        "--no-install-python-module",
        "--without-documentation",
        "--msvc-runtime=MT",
        "--build-tool=ninja",
        "--with-build-dir=$botanBuildDir"
    )
    Run $py $botanArgs
    Run $ninja @("-C", $botanBuildDir, "install")
    Set-Content -LiteralPath $botanStampPath -Value $botanModulesHash -Encoding ascii

    if (-not (Test-BotanReady -BotanPrefix $botanPrefix -ExpectedModulesHash $botanModulesHash)) {
        throw "Botan static install incomplete"
    }
}

function Build-SmallDeps {
    Ensure-SourceTools
    if (Test-DepsHot -DepsRoot $deps -BotanPrefix $botanPrefix -BotanModulesHash $botanModulesHash -JsonPrefix $jsonPrefix -ZlibPrefix $zlibPrefix -BzPrefix $bzPrefix) {
        Log "deps hot cache hit: skip small-deps"
        return
    }

    Ensure-Extracted -MarkerPath (Join-Path $botanSrc "license.txt") -ArchivePath $botanTar
    Ensure-Extracted -MarkerPath (Join-Path $jsonSrc "CMakeLists.txt") -ArchivePath $jsonTar
    Ensure-Extracted -MarkerPath (Join-Path $zlibSrc "CMakeLists.txt") -ArchivePath $zlibTar
    Ensure-Extracted -MarkerPath (Join-Path $bzSrc "bzlib.c") -ArchivePath $bzTar
    New-Item -ItemType Directory -Force -Path $direntSrcDir | Out-Null
    Get-Pinned $pins.dirent.header_url $direntHeaderSrc $pins.dirent.header_sha256 $null
    Get-Pinned $pins.dirent.license_url $direntLicenseSrc $pins.dirent.license_sha256 $null

    if (-not (Get-JsonCLib $jsonPrefix)) {
        Run "cmake.exe" (@(
            "-S", $jsonSrc, "-B", (Join-Path $work "json-c"),
            "-DCMAKE_INSTALL_PREFIX=$(To-CMakePath $jsonPrefix)",
            "-DBUILD_SHARED_LIBS=OFF", "-DBUILD_TESTING=OFF", "-DDISABLE_WERROR=ON"
        ) + $cmakeCommon)
        Run "cmake.exe" @("--build", (Join-Path $work "json-c"), "--config", "Release")
        Run "cmake.exe" @("--install", (Join-Path $work "json-c"), "--config", "Release")
    }

    if (-not (Get-ZlibLib $zlibPrefix)) {
        Run "cmake.exe" (@(
            "-S", $zlibSrc, "-B", (Join-Path $work "zlib"),
            "-DCMAKE_INSTALL_PREFIX=$(To-CMakePath $zlibPrefix)",
            "-DZLIB_BUILD_SHARED=OFF", "-DZLIB_BUILD_TESTING=OFF"
        ) + $cmakeCommon)
        Run "cmake.exe" @("--build", (Join-Path $work "zlib"), "--config", "Release")
        Run "cmake.exe" @("--install", (Join-Path $work "zlib"), "--config", "Release")
    }

    if (-not (Test-Path (Join-Path $bzPrefix "lib\bz2.lib"))) {
        Run "cmake.exe" (@(
            "-S", (Join-Path $root "scripts\windows\bzip2-static"),
            "-B", (Join-Path $work "bzip2"),
            "-DCMAKE_INSTALL_PREFIX=$(To-CMakePath $bzPrefix)",
            "-DBZIP2_SRC:PATH=$(To-CMakePath $bzSrc)"
        ) + $cmakeCommon)
        Run "cmake.exe" @("--build", (Join-Path $work "bzip2"), "--config", "Release")
        Run "cmake.exe" @("--install", (Join-Path $work "bzip2"), "--config", "Release")
    }

    New-Item -ItemType Directory -Force -Path $depsLicenses | Out-Null
    New-Item -ItemType Directory -Force -Path $direntInclude | Out-Null
    Copy-Item $direntHeaderSrc (Join-Path $direntInclude "dirent.h") -Force
    Copy-Item (Join-Path $botanSrc "license.txt") (Join-Path $depsLicenses "botan-license.txt") -Force
    Copy-Item $direntLicenseSrc (Join-Path $depsLicenses "dirent-LICENSE") -Force
    Copy-Item (Join-Path $jsonSrc "COPYING") (Join-Path $depsLicenses "json-c-COPYING") -Force
    Copy-Item (Join-Path $zlibSrc "LICENSE") (Join-Path $depsLicenses "zlib-LICENSE") -Force
    Copy-Item (Join-Path $bzSrc "LICENSE") (Join-Path $depsLicenses "bzip2-LICENSE") -Force

    if (-not (Test-DepsHot -DepsRoot $deps -BotanPrefix $botanPrefix -BotanModulesHash $botanModulesHash -JsonPrefix $jsonPrefix -ZlibPrefix $zlibPrefix -BzPrefix $bzPrefix)) {
        throw "small-deps stage finished but dependency cache is incomplete"
    }
}

function Build-Deps {
    Invoke-TimedStage "fetch-deps" { Build-FetchDeps }
    Invoke-TimedStage "botan" { Build-Botan }
    Invoke-TimedStage "small-deps" { Build-SmallDeps }
}

function Build-Rnp {
    Ensure-SourceTools
    if (-not (Test-DepsHot -DepsRoot $deps -BotanPrefix $botanPrefix -BotanModulesHash $botanModulesHash -JsonPrefix $jsonPrefix -ZlibPrefix $zlibPrefix -BzPrefix $bzPrefix)) {
        throw "dependency cache is incomplete; run -Stage deps first"
    }

    $rnpSrc = Ensure-RnpSources -SrcRoot $src -Pins $pins
    $zlibLib = Get-ZlibLib $zlibPrefix
    if (-not $zlibLib) { throw "zlib static library not found under $zlibPrefix\lib" }
    $jsonCLib = Get-JsonCLib $jsonPrefix
    if (-not $jsonCLib) { throw "json-c static library not found under $jsonPrefix\lib" }

    $rnpBuild = Join-Path $work "rnp"
    if (Test-Path $rnpBuild) { Remove-Item -Recurse -Force $rnpBuild }

    $rnpToolchain = Join-Path $work "rnp-toolchain.cmake"
@"
include("$(To-CMakePath $toolchain)")
add_compile_options($<$<C_COMPILER_ID:MSVC>:/DBOTAN_DLL=> $<$<CXX_COMPILER_ID:MSVC>:/DBOTAN_DLL=>)
"@ | Set-Content -LiteralPath $rnpToolchain -Encoding ascii
    $cmakeCommonRnp = @($cmakeCommon | Where-Object { $_ -notlike "-DCMAKE_TOOLCHAIN_FILE=*" })

    $rnpCompatInclude = Join-Path $work "rnp-compat-include"
    New-Item -ItemType Directory -Force -Path $rnpCompatInclude | Out-Null
    Copy-Item (Join-Path $direntInclude "dirent.h") (Join-Path $rnpCompatInclude "dirent.h") -Force
@"
#ifndef RNPARMOR_RNP_COMPAT_GETOPT_H
#define RNPARMOR_RNP_COMPAT_GETOPT_H

/*
 * Minimal placeholder header for Windows librnp build.
 * It exists only to satisfy uniwin.h -> getoptwin.h include checks.
 * The --target librnp build does not consume getopt symbols.
 */

#endif /* RNPARMOR_RNP_COMPAT_GETOPT_H */
"@ | Set-Content -LiteralPath (Join-Path $rnpCompatInclude "getopt.h") -Encoding ascii

    $link = "ws2_32.lib bcrypt.lib crypt32.lib user32.lib advapi32.lib"
    $savedInclude = $env:INCLUDE
    try {
        $compat = (To-CMakePath $rnpCompatInclude)
        if ([string]::IsNullOrEmpty($savedInclude)) {
            $env:INCLUDE = $rnpCompatInclude
        } else {
            $env:INCLUDE = "$rnpCompatInclude;$savedInclude"
        }

        Run "cmake.exe" (@(
            "-S", $rnpSrc, "-B", $rnpBuild,
            "-DCMAKE_TOOLCHAIN_FILE=$(To-CMakePath $rnpToolchain)",
            "-DCMAKE_INSTALL_PREFIX=$(To-CMakePath (Join-Path $deps 'rnp'))",
            "-DBUILD_SHARED_LIBS=ON",
            "-DBUILD_TESTING=OFF",
            "-DDOWNLOAD_GTEST=OFF",
            "-DENABLE_DOC=OFF",
            "-DENABLE_CRYPTO_REFRESH=OFF",
            "-DENABLE_PQC=OFF",
            "-DWITH_SEXP_CLI=OFF",
            "-DCRYPTO_BACKEND=botan",
            "-DBOTAN_ROOT_DIR=$(To-CMakePath $botanPrefix)",
            "-DCMAKE_PREFIX_PATH=$((To-CMakePath $jsonPrefix) + ';' + (To-CMakePath $zlibPrefix) + ';' + (To-CMakePath $bzPrefix))",
            "-DDIRENT_INCLUDE_DIR=$compat",
            "-DGETOPT_INCLUDE_DIR=$compat",
            "-DGETOPT_LIBRARY=kernel32.lib",
            "-DCMAKE_C_STANDARD_INCLUDE_DIRECTORIES=$compat",
            "-DCMAKE_CXX_STANDARD_INCLUDE_DIRECTORIES=$compat",
            "-DJSON-C_LIBRARY=$(To-CMakePath $jsonCLib.FullName)",
            "-DZLIB_LIBRARY=$(To-CMakePath $zlibLib.FullName)",
            "-DZLIB_INCLUDE_DIR=$(To-CMakePath (Join-Path $zlibPrefix 'include'))",
            "-DZLIB_USE_STATIC_LIBS=ON",
            "-DBZIP2_LIBRARY=$(To-CMakePath (Join-Path $bzPrefix 'lib\bz2.lib'))",
            "-DBZIP2_LIBRARIES=$(To-CMakePath (Join-Path $bzPrefix 'lib\bz2.lib'))",
            "-DBZIP2_INCLUDE_DIR=$(To-CMakePath (Join-Path $bzPrefix 'include'))",
            "-DBZIP2_INCLUDE_DIRS=$(To-CMakePath (Join-Path $bzPrefix 'include'))",
            "-DCMAKE_SHARED_LINKER_FLAGS=$link",
            "-DCMAKE_EXE_LINKER_FLAGS=$link"
        ) + $cmakeCommonRnp)

        Run "cmake.exe" @("--build", $rnpBuild, "--config", "Release", "--target", "librnp")
    } finally {
        $env:INCLUDE = $savedInclude
    }

    $dll = Get-ChildItem -Path $rnpBuild -Recurse -Filter "rnp.dll" |
        Where-Object { $_.FullName -notmatch "examples|tests" } |
        Select-Object -First 1
    if (-not $dll) {
        Get-ChildItem -Path $rnpBuild -Recurse -Filter "*.dll" | ForEach-Object { Write-Host $_.FullName }
        throw "rnp.dll was not produced"
    }

    Copy-Item -Force $dll.FullName $rnpDllPath
    Clear-PrebuiltStamp
    Publish-LibDlls @($rnpDllPath)
    Log "rnp.dll cached at $rnpDllPath"
    Write-Host "rnp.dll sha256 $(Get-Hash $rnpDllPath 'SHA256')"
}

function Build-Package {
    $libDir = Join-Path $root "out\lib"
    if (-not (Test-Path -LiteralPath $libDir)) {
        New-Item -ItemType Directory -Force -Path $libDir | Out-Null
    }
    $dllItems = @(Get-ChildItem -LiteralPath $libDir -Filter "*.dll" -File -ErrorAction SilentlyContinue)
    if ($dllItems.Count -eq 0) {
        if (-not (Test-Path -LiteralPath $rnpDllPath)) {
            $rnpBuild = Join-Path $work "rnp"
            if (Test-Path $rnpBuild) {
                $dll = Get-ChildItem -Path $rnpBuild -Recurse -Filter "rnp.dll" |
                    Where-Object { $_.FullName -notmatch "examples|tests" } |
                    Select-Object -First 1
                if ($dll) {
                    Copy-Item -Force $dll.FullName $rnpDllPath
                }
            }
        }
        if (Test-Path -LiteralPath $rnpDllPath) {
            Publish-LibDlls @($rnpDllPath)
            $dllItems = @(Get-ChildItem -LiteralPath $libDir -Filter "*.dll" -File)
        }
    }
    $rnpLib = $dllItems | Where-Object { $_.Name -ieq "rnp.dll" } | Select-Object -First 1
    if (-not $rnpLib) {
        throw "rnp.dll not found in out/lib; run -Stage prebuilt-rnp or -Stage rnp first"
    }

    $goCmd = Get-Command go.exe -ErrorAction SilentlyContinue
    if (-not $goCmd) { throw "go.exe is required for package stage" }
    $go = $goCmd.Source

    Log "go build (version $Version)"
    $env:CGO_ENABLED = "0"
    $env:GOOS = "windows"
    $env:GOARCH = "amd64"
    $hoverMod = New-MyGoFileHoverMod $go $root $work
    $exeBuilt = Join-Path $work "rnparmor.exe"
    $ldflags = "-s -w -H=windowsgui -X main.appVersion=$Version"
    $sysoPath = Join-Path $root "cmd\rnparmor\rsrc_windows_amd64.syso"
    try {
        Run $go @("run", ".\cmd\genwinres", "-ico", (Join-Path $root "assets\icons\rnparmor.ico"), "-out", $sysoPath)
        Run $go @("build", "-mod=readonly", "-modfile=$hoverMod", "-trimpath", "-ldflags", $ldflags, "-o", $exeBuilt, ".\cmd\rnparmor")
    } finally {
        if (Test-Path -LiteralPath $sysoPath) {
            Remove-Item -LiteralPath $sysoPath -Force
        }
    }

    if (Test-Path $dist) { Remove-Item -Recurse -Force $dist }
    New-Item -ItemType Directory -Force -Path $dist, (Join-Path $dist "licenses") | Out-Null

    Copy-Item $exeBuilt (Join-Path $dist "rnparmor.exe")
    foreach ($dll in $dllItems) {
        Copy-Item -LiteralPath $dll.FullName -Destination (Join-Path $dist $dll.Name) -Force
    }
    Copy-LicenseSet (Join-Path $dist "licenses")
    Copy-Item (Join-Path $root "LICENSE") (Join-Path $dist "LICENSE")
    $shippedDlls = (($dllItems | ForEach-Object { $_.Name }) | Sort-Object) -join "`n"
    $stampPath = Join-Path $root "out\prebuilt-rnp\source.txt"
    $bundleMode = "source"
    $bundleNote = "mode=source`nrepo=$($pins.rnp.source)`ntag=$($pins.rnp.tag)`ncommit=$($pins.rnp.commit)"
    if (Test-Path -LiteralPath $stampPath) {
        $bundleMode = "prebuilt"
        $bundleNote = (Get-Content -LiteralPath $stampPath -Raw).TrimEnd()
    }

    $dumpbin = Get-Command dumpbin.exe -ErrorAction SilentlyContinue
    if (-not $dumpbin) { throw "dumpbin.exe is missing; refusing to guess DLL dependencies" }

    $headerText = & dumpbin.exe /nologo /headers (Join-Path $dist "rnparmor.exe") | Out-String
    $subsystemLine = ""
    foreach ($line in ($headerText -split "`r?`n")) {
        if ($line -match '(?i)\bsubsystem\b') {
            $subsystemLine = $line.Trim()
            break
        }
    }
    if ($headerText -notmatch '(?im)^\s*[0-9a-f]+\s+subsystem\s+.*\bWindows\s+GUI\b') {
        throw "rnparmor.exe subsystem is not Windows GUI (expected -H=windowsgui); dumpbin line: $subsystemLine"
    }
    if ($headerText -notmatch '(?im)SECTION HEADER.*\r?\n\s*\.rsrc\s+name') {
        throw "rnparmor.exe is missing a .rsrc section; the icon resource was not linked"
    }
    Log "rnparmor.exe subsystem: $subsystemLine"

    $depReport = New-Object System.Text.StringBuilder
    $unknown = @()
    $packaged = @{}
    Get-ChildItem -LiteralPath $dist -Filter "*.dll" -File | ForEach-Object {
        $packaged[$_.Name.ToLower()] = $_.FullName
    }
    $queue = New-Object System.Collections.Generic.Queue[string]
    foreach ($path in @($packaged.Values)) { $queue.Enqueue([string]$path) }
    $queue.Enqueue((Join-Path $dist "rnparmor.exe"))
    $seen = @{}
    while ($queue.Count -gt 0) {
        $bin = [string]$queue.Dequeue()
        $leaf = (Split-Path $bin -Leaf).ToLower()
        if ($seen.ContainsKey($leaf)) { continue }
        $seen[$leaf] = $true
        $parsed = Get-DumpbinImports $bin
        [void]$depReport.AppendLine("==== $(Split-Path $bin -Leaf) ====")
        [void]$depReport.AppendLine($parsed.Text.TrimEnd())
        foreach ($name in @($parsed.Names)) {
            if (Test-SystemDll $name) { continue }
            if ($packaged.ContainsKey($name)) {
                if (-not $seen.ContainsKey($name)) { $queue.Enqueue([string]$packaged[$name]) }
                continue
            }
            $unknown += "$name from $(Split-Path $bin -Leaf)"
        }
    }
    $depPath = Join-Path $dist "DEPENDENCIES.txt"
    Set-Content -LiteralPath $depPath -Value $depReport.ToString() -Encoding utf8
    if ($unknown.Count -gt 0) {
        throw ("unexpected DLL imports, not bundled and not in the Windows system allowlist:`n" + ($unknown -join "`n"))
    }

$portableNote = @"
RnpArmor Windows x64 portable directory.

Start rnparmor.exe from this folder. It loads rnp.dll from the same directory
with an absolute path and LoadLibraryEx flags that do not search the current
directory or PATH.

This copy was built for testing. Do not put real keys or passphrases in it.
The program does not read the default keyring unless a later build adds an
explicit directory, and this build does not.

RnpArmor is licensed under the Apache License, Version 2.0 (see LICENSE). Third-party license texts are in licenses\.
zlib and bzip2 are linked into rnp.dll. Their licenses are still included.

A GitHub-hosted Windows runner is not a manual Windows 10 or 11 desktop test.
Chinese input and high-DPI were not tested. An in-flight librnp call cannot be
cancelled; cancellation only discards output after the call returns.
"@
    if ($bundleMode -eq "prebuilt") {
        $portableNote = @"
RnpArmor Windows x64 portable directory.

Start rnparmor.exe from this folder. It loads rnp.dll from the same directory
with an absolute path and LoadLibraryEx flags that do not search the current
directory or PATH. Runtime DLLs that rnp.dll imports sit in this same folder.

Prebuilt librnp:
$bundleNote

Shipped DLLs:
$shippedDlls

This copy was built for testing. Do not put real keys or passphrases in it.
The program does not read the default keyring unless a later build adds an
explicit directory, and this build does not.

RnpArmor is licensed under the Apache License, Version 2.0 (see LICENSE). Third-party license texts are in licenses\.

A GitHub-hosted Windows runner is not a manual Windows 10 or 11 desktop test.
Chinese input and high-DPI were not tested. An in-flight librnp call cannot be
cancelled; cancellation only discards output after the call returns.
"@
    }
    $portableNote | Set-Content -LiteralPath (Join-Path $dist "PORTABLE.txt") -Encoding utf8

    Push-Location $dist
    try {
        $files = Get-ChildItem -File -Recurse | Where-Object { $_.Name -ne "SHA256SUMS" } | ForEach-Object {
            $_.FullName.Substring($dist.Length + 1)
        } | Sort-Object

        $lines = foreach ($rel in $files) {
            $h = Get-Hash (Join-Path $dist $rel) "SHA256"
            "{0}  {1}" -f $h, ($rel -replace '\\', '/')
        }
        Set-Content -LiteralPath (Join-Path $dist "SHA256SUMS") -Value ($lines -join "`n") -Encoding ascii
    } finally {
        Pop-Location
    }

    # Tests use only the packaged DLL. PATH cannot supply a substitute.
    $savedPath = $env:PATH
    try {
        $env:PATH = "$env:SystemRoot\System32"
        $env:RNPARMOR_LIBRNP = (Resolve-Path (Join-Path $dist "rnp.dll")).Path
        foreach ($name in @("LIB", "INCLUDE", "LIBPATH", "VCINSTALLDIR", "VSINSTALLDIR")) {
            Remove-Item "Env:$name" -ErrorAction SilentlyContinue
        }

        Log "go test"
        $testLog = Join-Path $work "go-test.txt"
        $testErr = Join-Path $work "go-test-err.txt"
        Write-Host "go test with RNPARMOR_LIBRNP=$env:RNPARMOR_LIBRNP"
        $testCmd = @("test", "-mod=readonly", "-modfile=$hoverMod", "-count=1", "-timeout", "20m", "./internal/loadlib/", "./internal/rnp/", "./internal/mailpgp/", "./cmd/rnparmor/")
        $prevNative = $PSNativeCommandUseErrorActionPreference
        try {
            $PSNativeCommandUseErrorActionPreference = $false
            & $go @testCmd 1> $testLog 2> $testErr
        } finally {
            $PSNativeCommandUseErrorActionPreference = $prevNative
        }
        Get-Content $testLog, $testErr -ErrorAction SilentlyContinue
        if ($LASTEXITCODE -ne 0) {
            $tail = @()
            foreach ($p in @($testLog, $testErr)) {
                if (Test-Path -LiteralPath $p) {
                    $tail += (Get-Content -LiteralPath $p -ErrorAction SilentlyContinue |
                        ForEach-Object { $_.TrimEnd() } |
                        Where-Object { $_.Trim().Length -gt 0 })
                }
            }
            if ($tail.Count -gt 15) {
                $tail = $tail[($tail.Count - 15)..($tail.Count - 1)]
            }
            $ctx = if ($tail.Count -gt 0) { ($tail -join " | ") } else { "no log output" }
            throw "go test failed: $LASTEXITCODE :: $ctx"
        }

        Log "smoke"
        Remove-Item Env:RNPARMOR_LIBRNP -ErrorAction SilentlyContinue
        $smokeOut = Join-Path $work "smoke-out.txt"
        if (Test-Path -LiteralPath $smokeOut) {
            Remove-Item -LiteralPath $smokeOut -Force
        }
        $smokeErr = Join-Path $work "smoke-err.txt"
        if (Test-Path -LiteralPath $smokeErr) {
            Remove-Item -LiteralPath $smokeErr -Force
        }
        $smokeProc = Start-Process -FilePath (Join-Path $dist "rnparmor.exe") `
            -ArgumentList @("--smoke-test", "--smoke-out", "`"$smokeOut`"") `
            -WorkingDirectory $dist `
            -RedirectStandardError $smokeErr `
            -NoNewWindow -Wait -PassThru
        if ($smokeProc.ExitCode -ne 0) {
            $smokeErrText = ""
            if (Test-Path -LiteralPath $smokeErr) {
                $smokeErrText = Get-Content -LiteralPath $smokeErr -ErrorAction SilentlyContinue | Out-String
            }
            throw "smoke-test failed: $($smokeProc.ExitCode)`n$smokeErrText"
        }
        if (-not (Test-Path -LiteralPath $smokeOut)) {
            throw "smoke-test did not produce smoke-out file: $smokeOut"
        }
        $smokeText = Get-Content -LiteralPath $smokeOut -Raw
        if ($smokeText -notmatch ('(?m)^app_version=' + [regex]::Escape($Version) + '\s*$')) {
            throw "smoke-test did not report app_version=$Version`n$smokeText"
        }
        if ($smokeText -notmatch '(?m)^status=ok\s*$') {
            throw "smoke-test did not report status=ok`n$smokeText"
        }
        if ($smokeText -notmatch '(?m)^i18n=ok\s*$') {
            throw "smoke-test did not report i18n=ok`n$smokeText"
        }
        Write-Host $smokeText

        $proc = Start-Process -FilePath (Join-Path $dist "rnparmor.exe") -WorkingDirectory $dist -PassThru -WindowStyle Hidden
        $null = Wait-Process -Id $proc.Id -Timeout 12 -ErrorAction SilentlyContinue
        $running = -not $proc.HasExited
        $window = 0
        try {
            Add-Type @"
using System;
using System.Runtime.InteropServices;
public class RnpArmorWin {
  [DllImport("user32.dll", CharSet = CharSet.Unicode)]
  public static extern IntPtr FindWindow(string cls, string title);
}
"@
            $window = [RnpArmorWin]::FindWindow($null, "RnpArmor")
        } catch {
            Write-Host "FindWindow unavailable: $_"
        }
        if ($running) {
            Stop-Process -Id $proc.Id -Force
            $smokeState = "process still running after 12s; stopped"
        } else {
            $smokeState = "process exited $($proc.ExitCode)"
        }
    } finally {
        $env:PATH = $savedPath
    }

    Log "zip"
    $os = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion"
    $head = (& git.exe -C $root rev-parse HEAD).Trim()
    if (Test-Path $zip) { Remove-Item -Force $zip }
    Push-Location (Split-Path $dist -Parent)
    try {
        Compress-Archive -Path (Split-Path $dist -Leaf) -DestinationPath $zip -Force
    } finally {
        Pop-Location
    }

    Log "inno setup"
    $isccCmd = Get-Command iscc.exe -ErrorAction SilentlyContinue
    if ($isccCmd) {
        $iscc = $isccCmd.Source
    } else {
        $iscc = $null
        $pf86 = ${env:ProgramFiles(x86)}
        if ($pf86) {
            $candidate = Join-Path $pf86 "Inno Setup 6\ISCC.exe"
            if (Test-Path -LiteralPath $candidate) { $iscc = $candidate }
        }
        if (-not $iscc) {
            $pf64 = $env:ProgramFiles
            if ($pf64) {
                $candidate = Join-Path $pf64 "Inno Setup 6\ISCC.exe"
                if (Test-Path -LiteralPath $candidate) { $iscc = $candidate }
            }
        }
    }
    if (-not $iscc) {
        throw "ISCC.exe not found. Install Inno Setup 6 or put iscc.exe on PATH"
    }

    $installerVer = ($Version -replace '^v', '')
    if ($installerVer -match '^\d+\.\d+\.\d+$') {
        $installerVerInfo = "$installerVer.0"
    } elseif ($installerVer -match '^\d+\.\d+\.\d+\.\d+$') {
        $installerVerInfo = $installerVer
    } else {
        $installerVerInfo = "0.0.0.0"
    }

    $iss = Join-Path $root "packaging\windows\rnparmor.iss"
    if (-not (Test-Path -LiteralPath $iss)) {
        throw "Inno Setup script missing: $iss"
    }
    $issText = Get-Content -LiteralPath $iss -Raw
    foreach ($needle in @(
        'Source: "{#SourceDir}\*.dll"; DestDir: "{app}"',
        'Source: "{#SourceDir}\licenses\*"; DestDir: "{app}\licenses"'
    )) {
        if (-not $issText.Contains($needle)) {
            throw "Inno Setup script does not install sibling DLLs and licenses into {app}: missing $needle"
        }
    }
    Run $iscc @(
        "/DAppVersion=$installerVer",
        "/DAppVersionInfo=$installerVerInfo",
        "/DSourceDir=$dist",
        "/DOutputDir=$(Join-Path $root 'out')",
        "/DOutputBaseFilename=rnparmor-windows-amd64-setup",
        $iss
    )

    $installer = Join-Path $root "out\rnparmor-windows-amd64-setup.exe"
    if (-not (Test-Path -LiteralPath $installer)) {
        throw "installer not produced: $installer"
    }
    $installerItem = Get-Item -LiteralPath $installer
    if ($installerItem.Length -le 0) {
        throw "installer is empty: $installer"
    }

    $zipHash = Get-Hash $zip "SHA256"
    $installerHash = Get-Hash $installer "SHA256"
    $listing = (Get-ChildItem -Recurse -File $dist | ForEach-Object {
        "{0}`t{1}" -f $_.Length, $_.FullName.Substring($dist.Length + 1)
    }) -join "`n"

@"
commit $head
version $Version
os $($os.ProductName) build $($os.CurrentBuild) display $($os.DisplayVersion)
go $(& $go version)
dll $($rnpLib.FullName)
rnp_bundle:
$bundleNote
shipped_dlls:
$shippedDlls
RNPARMOR_LIBRNP during tests: packaged rnp.dll, PATH=$env:SystemRoot\System32
go test: passed
smoke: $smokeState
subsystem: $subsystemLine
FindWindow RnpArmor: $window
zip sha256 $zipHash
installer sha256 $installerHash
files:
$listing
"@ | Set-Content -LiteralPath $report -Encoding utf8

    Write-Host "ZIP $zip"
    Write-Host "SHA256 $zipHash"
    Write-Host "INSTALLER $installer"
    Write-Host "INSTALLER_SHA256 $installerHash"
    Get-Content $report
}

try {
    switch ($Stage) {
        "fetch-deps" { Invoke-TimedStage "fetch-deps" { Build-FetchDeps } }
        "botan" { Invoke-TimedStage "botan" { Build-Botan } }
        "small-deps" { Invoke-TimedStage "small-deps" { Build-SmallDeps } }
        "deps" { Invoke-TimedStage "deps" { Build-Deps } }
        "rnp" { Invoke-TimedStage "rnp" { Build-Rnp } }
        "prebuilt-rnp" { Invoke-TimedStage "prebuilt-rnp" { Build-PrebuiltRnp } }
        "package" { Invoke-TimedStage "package" { Build-Package } }
        "all" {
            Invoke-TimedStage "deps" { Build-Deps }
            Invoke-TimedStage "rnp" { Build-Rnp }
            Invoke-TimedStage "package" { Build-Package }
        }
        default { throw "unsupported stage: $Stage" }
    }

    Log "build-windows.ps1 finished, stage=$Stage"
} catch {
    Emit-Error ("build-windows-$Stage") $_.Exception.Message
    throw
}
