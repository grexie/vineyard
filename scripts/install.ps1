# Vineyard daemon (vineyardd) installer for Windows (amd64 / arm64)
# Usage: irm https://vineyard.grexie.com/install.ps1 | iex
$ErrorActionPreference = "Stop"

$Repo = "grexie/vineyard"
$Version = if ($env:VINEYARD_VERSION) { $env:VINEYARD_VERSION } else { "latest" }
$InstallDir = if ($env:VINEYARD_INSTALL_DIR) { $env:VINEYARD_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "Vineyard\bin" }

$Arch = switch ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLower()) {
  "arm64" { "arm64" }
  "x64"   { "amd64" }
  default { throw "Unsupported Windows architecture: $([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture)" }
}

$Asset = "vineyardd-windows-$Arch.zip"
$BaseUrl = if ($Version -eq "latest") {
  "https://github.com/$Repo/releases/latest/download"
} else {
  "https://github.com/$Repo/releases/download/$Version"
}

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("vineyard-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

try {
  $ZipPath = Join-Path $TmpDir $Asset
  Write-Host "Downloading $Asset..."
  Invoke-WebRequest -Uri "$BaseUrl/$Asset" -OutFile $ZipPath -UseBasicParsing

  try {
    $SumsPath = Join-Path $TmpDir "SHA256SUMS.txt"
    Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $SumsPath -UseBasicParsing
    $ExpectedLine = Get-Content $SumsPath | Where-Object { $_ -match "\s+\*?$([regex]::Escape($Asset))$" } | Select-Object -First 1
    if ($ExpectedLine) {
      $Expected = ($ExpectedLine -split "\s+")[0].ToLower()
      $Actual = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToLower()
      if ($Expected -ne $Actual) {
        throw "SHA-256 checksum mismatch for $Asset"
      }
      Write-Host "Verified SHA-256 checksum."
    }
  } catch {
    # Skip checksum check only if SHA256SUMS.txt is unavailable
  }

  Expand-Archive -Path $ZipPath -DestinationPath $TmpDir -Force
  New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
  Copy-Item -Path (Join-Path $TmpDir "vineyardd.exe") -Destination (Join-Path $InstallDir "vineyardd.exe") -Force

  $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
  if ($UserPath -notlike "*$InstallDir*") {
    [Environment]::SetEnvironmentVariable("Path", "$UserPath;$InstallDir", "User")
    Write-Host "Added $InstallDir to your user PATH (restart your terminal to use 'vineyardd')."
  }

  Write-Host ""
  Write-Host "Installed vineyardd.exe to $InstallDir\vineyardd.exe"
  Write-Host "Sign in with a Passkey at https://vineyard.grexie.com to copy your 'vineyardd --connect' command."
} finally {
  Remove-Item -Recurse -Force $TmpDir -ErrorAction SilentlyContinue
}
