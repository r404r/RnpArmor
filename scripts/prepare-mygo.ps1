# Copy pinned MyGo v1.0.0-beta.4 and apply
# third_party/patches/mygo-v1.0.0-beta.4-*.patch. go.mod requires that
# version and replaces it with this copy. -modfile=out/go.mod selects the
# same tree. When the module cache does not already contain the pin, this
# downloads github.com/egoist/mygo@v1.0.0-beta.4 and checks the upstream
# commit and go.sum. Patches are applied only to the build-local copy.
# The module cache is not patched.
$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$version = "v1.0.0-beta.4"
$upstream = "12323e4996822ab48ca39cf56a5913c7936841aa"
$dest = Join-Path $root ("out\mygo-" + $version)
$modfile = Join-Path $root "out\go.mod"
$sumfile = Join-Path $root "out\go.sum"
$patches = @(Get-ChildItem -Path (Join-Path $root "third_party\patches") -Filter "mygo-$version-*.patch" -File | Sort-Object Name)
$sha = [System.Security.Cryptography.SHA256]::Create()
$stampRaw = [Text.StringBuilder]::new()
foreach ($patch in $patches) {
    $bytes = [IO.File]::ReadAllBytes($patch.FullName)
    $hash = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace("-", "").ToLowerInvariant()
    [void]$stampRaw.AppendLine("$hash $($patch.Name)")
}
$stamp = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($stampRaw.ToString()))).Replace("-", "").ToLowerInvariant()
$stampFile = Join-Path $dest ".rnparmor-stamp"
if ((Test-Path -LiteralPath $stampFile) -and ((Get-Content -LiteralPath $stampFile -Raw).Trim() -eq $stamp) -and (Test-Path -LiteralPath $modfile)) {
    exit 0
}
$modcache = $env:GOMODCACHE
if (-not $modcache) {
    $modcache = (& go env GOMODCACHE).Trim()
}
$src = Join-Path $modcache ("github.com\egoist\mygo@" + $version)
if (-not (Test-Path -LiteralPath $src)) {
    $raw = & go mod download -json "github.com/egoist/mygo@$version" | Out-String
    if ($LASTEXITCODE -ne 0) {
        throw "prepare-mygo: cannot download github.com/egoist/mygo@$version"
    }
    $mod = $raw | ConvertFrom-Json
    $gotHash = ""
    if ($mod.Origin) { $gotHash = [string]$mod.Origin.Hash }
    $wantSum = $null
    foreach ($line in Get-Content -LiteralPath (Join-Path $root "go.sum")) {
        if ($line -match "^github.com/egoist/mygo $version (h1:\S+)$") {
            $wantSum = $Matches[1]
            break
        }
    }
    if ($mod.Version -ne $version -or $gotHash -ne $upstream -or -not $wantSum -or $mod.Sum -ne $wantSum -or -not $mod.Dir -or -not (Test-Path -LiteralPath $mod.Dir)) {
        throw "prepare-mygo: pinned download mismatch version=$($mod.Version) hash=$gotHash sum=$($mod.Sum) dir=$($mod.Dir)"
    }
    $prefix = $dest + [IO.Path]::DirectorySeparatorChar
    if ($mod.Dir -eq $dest -or $mod.Dir.StartsWith($prefix)) {
        throw "prepare-mygo: download resolved the patched tree"
    }
    $src = $mod.Dir
}
if (Test-Path -LiteralPath $dest) {
    Remove-Item -LiteralPath $dest -Recurse -Force
}
New-Item -ItemType Directory -Force -Path (Join-Path $root "out") | Out-Null
Copy-Item -LiteralPath $src -Destination $dest -Recurse -Force
# dest is inside this repository. Stop git from using that checkout, or
# apply skips every path that is not a file of RnpArmor itself.
$env:GIT_CEILING_DIRECTORIES = $root
foreach ($patch in $patches) {
    & git -C $dest apply --whitespace=nowarn $patch.FullName
    if ($LASTEXITCODE -ne 0) {
        throw "prepare-mygo: failed to apply $($patch.Name)"
    }
}
Set-Content -LiteralPath $stampFile -Value $stamp -NoNewline
Copy-Item -LiteralPath (Join-Path $root "go.mod") -Destination $modfile -Force
Copy-Item -LiteralPath (Join-Path $root "go.sum") -Destination $sumfile -Force
$modText = Get-Content -LiteralPath $modfile -Raw
if ($modText -notmatch 'github.com/egoist/mygo =>') {
    Add-Content -LiteralPath $modfile -Value "`nreplace github.com/egoist/mygo => ./out/mygo-$version`n"
}
