[CmdletBinding()]
param(
    [string]$BinDir = "",
    [switch]$IncludeNuclei = $false
)

$ErrorActionPreference = "Stop"

# Ensure TLS 1.2+ for GitHub API on PowerShell 5.1 & 7+
try {
    [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12 -bor [System.Net.SecurityProtocolType]::Tls13
} catch {
    [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12
}

if ([string]::IsNullOrWhiteSpace($BinDir)) {
    $scriptDir = $PSScriptRoot
    if (-not $scriptDir) {
        $scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
    }
    if (-not $scriptDir) {
        $scriptDir = (Get-Location).Path
    }
    $BinDir = Join-Path $scriptDir "bin"
}

if (-not (Test-Path $BinDir)) {
    New-Item -ItemType Directory -Path $BinDir -Force | Out-Null
}

$arch = if ([System.Environment]::Is64BitOperatingSystem) {
    if ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture -eq [System.Runtime.InteropServices.Architecture]::Arm64) {
        "arm64"
    } else {
        "amd64"
    }
} else {
    "386"
}

Write-Host "[*] Downloading ProjectDiscovery tools (windows/$arch)..." -ForegroundColor Cyan

function Test-AllowedGitHubUrl {
    param([string]$Url)
    if ([string]::IsNullOrWhiteSpace($Url)) { return $false }
    try {
        $uri = [Uri]$Url
        $allowedHosts = @("github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com")
        return ($uri.Scheme -eq "https") -and ($allowedHosts -contains $uri.Host.ToLowerInvariant())
    } catch {
        return $false
    }
}

function Install-PDTool {
    param(
        [string]$Repo,
        [string]$ToolName
    )

    $apiUrl = "https://api.github.com/repos/projectdiscovery/$Repo/releases/latest"
    $tempRoot = Join-Path $env:TEMP ("cybermes-pd-" + [System.IO.Path]::GetRandomFileName())
    try {
        $headers = @{ "User-Agent" = "Cybermes-Installer" }
        $release = Invoke-RestMethod -Uri $apiUrl -Headers $headers -TimeoutSec 15

        $asset = $release.assets | Where-Object {
            $_.name -like "*${ToolName}*_windows_${arch}.zip"
        } | Select-Object -First 1

        if (-not $asset) {
            Write-Host "[!] Asset not found for $ToolName (windows/$arch)" -ForegroundColor DarkYellow
            return
        }

        $checksumAsset = $release.assets | Where-Object {
            $_.name -like "*checksums*.txt"
        } | Select-Object -First 1

        if (-not $checksumAsset) {
            Write-Host "[!] Refusing to install $ToolName : release checksums file not found (fail-closed)" -ForegroundColor Red
            return
        }

        if (-not (Test-AllowedGitHubUrl -Url $asset.browser_download_url) -or -not (Test-AllowedGitHubUrl -Url $checksumAsset.browser_download_url)) {
            Write-Host "[!] Refusing to install $ToolName : untrusted download host" -ForegroundColor Red
            return
        }

        New-Item -ItemType Directory -Path $tempRoot -Force | Out-Null
        $tempZip = Join-Path $tempRoot $asset.name
        $tempChecksums = Join-Path $tempRoot "checksums.txt"
        $tempExtract = Join-Path $tempRoot "extract"

        Invoke-WebRequest -Uri $checksumAsset.browser_download_url -Headers $headers -OutFile $tempChecksums -TimeoutSec 30 -UseBasicParsing
        Invoke-WebRequest -Uri $asset.browser_download_url -Headers $headers -OutFile $tempZip -TimeoutSec 60 -UseBasicParsing

        $expectedHash = $null
        foreach ($line in Get-Content -Path $tempChecksums) {
            if ($line -match '^\s*([a-fA-F0-9]{64})\s+\*?(.+?)\s*$') {
                $entryFile = [System.IO.Path]::GetFileName($Matches[2])
                if ($entryFile -eq $asset.name) {
                    $expectedHash = $Matches[1].ToLowerInvariant()
                    break
                }
            }
        }

        if (-not $expectedHash) {
            Write-Host "[!] Refusing to install $ToolName : SHA-256 entry missing for $($asset.name)" -ForegroundColor Red
            return
        }

        $actualHash = (Get-FileHash -Path $tempZip -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualHash -ne $expectedHash) {
            Write-Host "[-] SHA-256 checksum mismatch for $ToolName ($($asset.name))! Aborting install." -ForegroundColor Red
            return
        }

        Expand-Archive -Path $tempZip -DestinationPath $tempExtract -Force

        $exeFile = Get-ChildItem -Path $tempExtract -Filter "$ToolName.exe" -Recurse | Select-Object -First 1
        if ($exeFile) {
            $destFile = Join-Path $BinDir "$ToolName.exe"
            Copy-Item -Path $exeFile.FullName -Destination $destFile -Force
            Write-Host "[+] Verified (SHA-256) & installed $ToolName -> $destFile" -ForegroundColor Green
        }
    } catch {
        Write-Host "[!] Failed downloading $ToolName : $_" -ForegroundColor DarkYellow
    } finally {
        if (Test-Path $tempRoot) {
            Remove-Item -Path $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

# Core Lightweight Tools
$tools = @(
    @{ Repo = "subfinder"; Tool = "subfinder" },
    @{ Repo = "httpx"; Tool = "httpx" },
    @{ Repo = "katana"; Tool = "katana" }
)

if ($IncludeNuclei) {
    Write-Host "[*] Nuclei included as requested (-IncludeNuclei)..." -ForegroundColor Cyan
    $tools += @{ Repo = "nuclei"; Tool = "nuclei" }
} else {
    Write-Host "[i] Nuclei skipped by default (On-Demand / Optional). Use -IncludeNuclei to install." -ForegroundColor DarkGray
}

foreach ($t in $tools) {
    Install-PDTool -Repo $t.Repo -ToolName $t.Tool
}

$nucleiExe = Join-Path $BinDir "nuclei.exe"
if ($IncludeNuclei -and (Test-Path $nucleiExe)) {
    Write-Host "[*] Updating Nuclei templates..." -ForegroundColor Cyan
    try {
        & $nucleiExe -update-templates -silent
        Write-Host "[+] Nuclei templates updated" -ForegroundColor Green
    } catch {
        Write-Host "[!] Template update skipped" -ForegroundColor DarkYellow
    }
}
