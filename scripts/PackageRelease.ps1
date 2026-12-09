#Requires -Version 3.0
<#
.SYNOPSIS
  Zip 9SEC_EvidW.exe for GitHub Releases (EXE-only bundle).
  By default run regression and the formal release build, then optionally create or update a release via GitHub CLI (gh).

.EXAMPLE
  .\scripts\PackageRelease.ps1
  .\scripts\PackageRelease.ps1 -SkipBuild
  .\scripts\PackageRelease.ps1 -Version v0.21.0 -Publish
#>
param(
    [string]$Version = "",
    [switch]$SkipBuild,
    [switch]$Publish,
    [string]$Notes = "",
    [switch]$Draft
)

$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$exePath = Join-Path $root "9SEC_EvidW.exe"
$specPath = Join-Path $root "docs\SPEC.md"

if (-not $SkipBuild) {
    Write-Host "[+] Running regression gate..."
    $regression = Join-Path $root "run_review_regression.bat"
    & cmd.exe /c "cd /d `"$root`" && call `"$regression`""
    if ($LASTEXITCODE -ne 0) {
        throw "run_review_regression.bat failed with exit code $LASTEXITCODE"
    }

    Write-Host "[+] Running build_release.bat..."
    $build = Join-Path $root "build_release.bat"
    & cmd.exe /c "cd /d `"$root`" && call `"$build`""
    if ($LASTEXITCODE -ne 0) {
        throw "build_release.bat failed with exit code $LASTEXITCODE"
    }
}

if (-not (Test-Path -LiteralPath $exePath)) {
    throw "9SEC_EvidW.exe not found at $exePath. Run build_release.bat or use -SkipBuild after building."
}

if ([string]::IsNullOrWhiteSpace($Version)) {
    if (-not (Test-Path -LiteralPath $specPath)) {
        throw "docs\SPEC.md not found; pass -Version vX.Y.Z explicitly."
    }
    # Read UTF-8 from bytes (with or without BOM); avoid Get-Content encoding mismatches on some hosts.
    $bytes = [System.IO.File]::ReadAllBytes($specPath)
    $off = 0
    if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) {
        $off = 3
    }
    $text = [System.Text.Encoding]::UTF8.GetString($bytes, $off, $bytes.Length - $off)
    $lines = [regex]::Split($text, '\r?\n')
    $found = $false
    $max = [Math]::Min(18, $lines.Length)
    for ($i = 0; $i -lt $max; $i++) {
        $line = $lines[$i]
        if ($line -match '(v\d+\.\d+\.\d+)\b') {
            $Version = $Matches[1]
            $found = $true
            break
        }
    }
    if (-not $found) {
        throw "Could not parse version from docs\SPEC.md (first ~18 lines, expected vX.Y.Z). Use -Version vX.Y.Z."
    }
}

$Version = $Version.Trim()
if (-not $Version.StartsWith("v", [StringComparison]::OrdinalIgnoreCase)) {
    $Version = "v$Version"
}

try {
    $expectedVersion = [System.Version]::Parse($Version.Substring(1))
    $fileVersionInfo = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($exePath)
    $actualVersion = [System.Version]::Parse($fileVersionInfo.FileVersion)
} catch {
    throw "Could not validate the release EXE version: $($_.Exception.Message)"
}
if ($actualVersion.Major -ne $expectedVersion.Major -or
    $actualVersion.Minor -ne $expectedVersion.Minor -or
    $actualVersion.Build -ne $expectedVersion.Build) {
    throw "Release EXE version $actualVersion does not match package version $Version."
}
if (-not [string]::Equals($fileVersionInfo.OriginalFilename, "9SEC_EvidW.exe", [StringComparison]::OrdinalIgnoreCase)) {
    throw "Release EXE OriginalFilename is '$($fileVersionInfo.OriginalFilename)', expected '9SEC_EvidW.exe'."
}

$signature = Get-AuthenticodeSignature -LiteralPath $exePath
if (-not $signature.SignerCertificate) {
    throw "Release EXE is not Authenticode signed."
}
if ($signature.Status -eq [System.Management.Automation.SignatureStatus]::NotSigned -or
    $signature.Status -eq [System.Management.Automation.SignatureStatus]::HashMismatch) {
    throw "Release EXE signature validation failed: $($signature.Status)."
}
if (-not $signature.TimeStamperCertificate) {
    throw "Release EXE does not contain a trusted timestamp."
}

$distDir = Join-Path $root "dist"
New-Item -ItemType Directory -Force -Path $distDir | Out-Null
$zipName = "9SEC_Evidence_Workbench_$Version.zip"
$zipPath = Join-Path $distDir $zipName
$checksumName = "$zipName.sha256"
$checksumPath = Join-Path $distDir $checksumName

if (Test-Path -LiteralPath $zipPath) {
    Remove-Item -LiteralPath $zipPath -Force
}
if (Test-Path -LiteralPath $checksumPath) {
    Remove-Item -LiteralPath $checksumPath -Force
}
Write-Host "[+] Compressing $exePath -> $zipPath"
Compress-Archive -LiteralPath $exePath -DestinationPath $zipPath -CompressionLevel Optimal
Write-Host "[+] OK: $zipPath"

$stream = [System.IO.File]::OpenRead($zipPath)
$hasher = [System.Security.Cryptography.SHA256]::Create()
try {
    $hashBytes = $hasher.ComputeHash($stream)
} finally {
    $stream.Dispose()
    $hasher.Dispose()
}
$hash = ([System.BitConverter]::ToString($hashBytes)).Replace("-", "").ToLowerInvariant()
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
# LF line ending (sha256sum format) so `sha256sum -c` works on Linux/macOS as well as Windows.
[System.IO.File]::WriteAllText($checksumPath, "$hash  $zipName`n", $utf8NoBom)
Write-Host "[+] SHA-256: $hash"
Write-Host "[+] OK: $checksumPath"

if (-not $Publish) {
    Write-Host @"

[!] Zip only (no GitHub upload). To publish:
    gh auth login
    .\scripts\PackageRelease.ps1 -SkipBuild -Publish -Version $Version

Or upload $zipPath and $checksumPath manually in the repo Releases page.
"@
    exit 0
}

$gh = Get-Command gh -ErrorAction SilentlyContinue
if (-not $gh) {
    throw "GitHub CLI (gh) is not in PATH; -Publish cannot continue. The local ZIP remains at $zipPath."
}

$releaseNotes = $Notes
if ([string]::IsNullOrWhiteSpace($releaseNotes)) {
    $releaseNotes = "Portable **9SEC_EvidW.exe** only (extract and run). Windows, .NET Framework 4.5+. See repository README."
}

$tag = $Version
# gh prints "release not found" to stderr when missing; with $ErrorActionPreference Stop that would halt the script.
$prevEap = $ErrorActionPreference
$ErrorActionPreference = "SilentlyContinue"
$null = & gh release view $tag 2>&1
$releaseExists = ($LASTEXITCODE -eq 0)
$ErrorActionPreference = $prevEap

$draftArg = @()
if ($Draft) {
    $draftArg = @("--draft")
}

$ErrorActionPreference = "SilentlyContinue"
if ($releaseExists) {
    Write-Host "[+] Uploading assets to existing release $tag..."
    & gh release upload $tag $zipPath $checksumPath --clobber
    $ec = $LASTEXITCODE
    $ErrorActionPreference = $prevEap
    if ($ec -ne 0) {
        throw "gh release upload failed"
    }
    Write-Host "[+] Uploaded $zipName and $checksumName to release $tag"
} else {
    Write-Host "[+] Creating release $tag..."
    $createArgs = @("release", "create", $tag, $zipPath, $checksumPath, "--title", "9SEC Evidence Workbench $Version", "--notes", $releaseNotes) + $draftArg
    & gh @createArgs
    $ec = $LASTEXITCODE
    $ErrorActionPreference = $prevEap
    if ($ec -ne 0) {
        throw "gh release create failed (is the tag valid and branch pushed?)"
    }
    Write-Host "[+] Created release $tag with $zipName and $checksumName"
}
