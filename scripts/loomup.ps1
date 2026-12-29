$ErrorActionPreference = "Stop"

$Repo = "veyll-lang/loom"
$Prefix = if ($env:LOOM_PREFIX) { $env:LOOM_PREFIX } else { Join-Path $HOME ".loom" }
$Version = if ($env:LOOM_VERSION) { $env:LOOM_VERSION } else { "latest" }
$Force = $env:LOOM_FORCE -eq "1"
$BinDir = Join-Path $Prefix "bin"
$Target = "x86_64-pc-windows-msvc"

if ($Version -eq "latest") {
  $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest"
  $Tag = $rel.tag_name
} else {
  $Tag = $Version
}

if (-not $Tag) {
  throw "Could not resolve Loom release tag"
}

$Ver = $Tag.TrimStart("v")
$LoomExe = Join-Path $BinDir "loom.exe"
if (-not $Force -and (Test-Path $LoomExe)) {
  $cur = (& $LoomExe --version) -replace '^.*\s+', ''
  if ($cur -eq $Ver) {
    Write-Host "● loom $Ver is already installed in $BinDir"
    exit 0
  }
}

$Tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("loomup-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $Tmp | Out-Null

try {
  $Archive = "loom-$Tag-$Target.zip"
  $BaseUrl = "https://github.com/$Repo/releases/download/$Tag"
  $ArchivePath = Join-Path $Tmp $Archive
  $SumsPath = Join-Path $Tmp "SHA256SUMS"

  Invoke-WebRequest -Uri "$BaseUrl/$Archive" -OutFile $ArchivePath
  Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS" -OutFile $SumsPath

  $expected = (Get-Content $SumsPath | Where-Object { $_ -match [regex]::Escape($Archive) } | Select-Object -First 1) -split '\s+' | Select-Object -First 1
  $actual = (Get-FileHash $ArchivePath -Algorithm SHA256).Hash.ToLower()
  if (-not $expected -or $actual -ne $expected.ToLower()) {
    throw "SHA-256 verification failed for $Archive"
  }

  Expand-Archive -Path $ArchivePath -DestinationPath $Tmp -Force
  New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
  $Extracted = Join-Path $Tmp "loom-$Tag-$Target"

  function Install-BinarySafe([string]$Source, [string]$Dest) {
    $old = "$Dest.old"
    if (Test-Path $old) {
      Remove-Item -Force -ErrorAction SilentlyContinue $old
      if (Test-Path $old) {
        $old = "$Dest.old." + [guid]::NewGuid().ToString("N").Substring(0, 8)
      }
    }
    if (Test-Path $Dest) {
      Move-Item -Path $Dest -Destination $old -Force
    }
    Copy-Item $Source $Dest -Force
    if (Test-Path $old) {
      Remove-Item -Force -ErrorAction SilentlyContinue $old
      if (Test-Path $old) {
        Start-Process -WindowStyle Hidden -FilePath "cmd.exe" -ArgumentList "/C", "ping -n 3 127.0.0.1 >nul & del /f /q `"$old`"" | Out-Null
      }
    }
  }

  Install-BinarySafe (Join-Path $Extracted "loom.exe") (Join-Path $BinDir "loom.exe")
  Install-BinarySafe (Join-Path $Extracted "loom-server.exe") (Join-Path $BinDir "loom-server.exe")

  $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
  if ($userPath -notlike "*$BinDir*") {
    [Environment]::SetEnvironmentVariable("Path", "$userPath;$BinDir", "User")
  }

  @{ loom_version = $Ver; target = $Target; prefix = $Prefix } | ConvertTo-Json | Set-Content (Join-Path $Prefix "toolchain.json")
  @{ latest_loom = $Ver } | ConvertTo-Json | Set-Content (Join-Path $Prefix "update-check.json")

  & (Join-Path $BinDir "loom.exe") --version
  Write-Host "● Installed loom $Ver and loom-server.exe to $BinDir"
} finally {
  Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $Tmp
}
