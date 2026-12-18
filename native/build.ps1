# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
# Builds libyara.dll (Win64 and Win32) from the official source of VirusTotal/yara and copies it to ..\bin.
# With OpenSSL (the default) the signature parts of the pe module work: OpenSSL is fetched as a source tag, built static (libcrypto, /MT) and linked into the DLL.
#
# Needs: git, CMake, Visual Studio 2022 or its Build Tools (workload "Desktop development with C++"), and with OpenSSL a native Windows Perl
# (Strawberry Perl; the Perl of Git for Windows does not work for OpenSSL). Everything is built in a temp folder.
#
#   build.cmd                   double-click or run in a command prompt: checks the tools, then builds (calls this script)
#   .\build.ps1 -Check          only checks the tools and prints the winget commands for the missing ones
#   .\build.ps1                 builds the tags in $Tag and $OpenSslTag
#   .\build.ps1 -Tag v4.6.0 -Work D:\temp\yara
#   .\build.ps1 -NoOpenSsl      without OpenSSL: needs no Perl, builds faster; the Windows crypto API does the hashes, no pe.signatures
#   .\build.ps1 -Bin D:\out     write the DLLs and licence texts to another folder than ..\bin
param(
  [string]$Tag = 'v4.6.0',
  [string]$OpenSslTag = 'openssl-3.0.22',
  [switch]$NoOpenSsl,
  [switch]$Check,
  [string]$Work = (Join-Path $env:TEMP 'delphiyara-build'),
  [string]$Bin = ''
)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $Bin) { $Bin = Join-Path (Split-Path -Parent $here) 'bin' }

function Find-VisualStudio {
  $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
  if (-not (Test-Path $vswhere)) { return $null }
  $path = & $vswhere -latest -products * -version '[17.0,18.0)' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
  if ($path) { return ($path | Select-Object -First 1) }
  return $null
}

function Test-WindowsPerl {
  if (-not (Get-Command perl -ErrorAction SilentlyContinue)) { return $false }
  return ((& perl -e 'print $^O') -eq 'MSWin32')
}

# returns the Visual Studio folder; prints the install commands and ends the script when something is missing
function Test-Tools {
  $missing = @()
  if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    $missing += 'git         winget install --id Git.Git -e'
  }
  if (-not (Get-Command cmake -ErrorAction SilentlyContinue)) {
    $missing += 'CMake       winget install --id Kitware.CMake -e'
  }
  $vs = Find-VisualStudio
  if (-not $vs) {
    $missing += 'C++ tools   winget install --id Microsoft.VisualStudio.2022.BuildTools -e --override "--passive --wait --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"'
  }
  if (-not $NoOpenSsl -and -not (Test-WindowsPerl)) {
    $missing += 'Perl        winget install --id StrawberryPerl.StrawberryPerl -e   (or build with -NoOpenSsl, which needs no Perl)'
  }
  if ($missing.Count -gt 0) {
    Write-Host 'Missing tools. Install them, open a new command prompt (so that the PATH is current) and run this script again:'
    $missing | ForEach-Object { Write-Host ('  ' + $_) }
    exit 1
  }
  Write-Host ('git, CMake, Visual Studio (' + $vs + ')' + $(if ($NoOpenSsl) { '' } else { ', Strawberry Perl' }) + ': found')
  return $vs
}

$vsPath = Test-Tools
if ($Check) { return }

New-Item -ItemType Directory -Force $Work | Out-Null
$src = Join-Path $Work 'yara'
if (-not (Test-Path (Join-Path $src 'libyara'))) {
  git clone --depth 1 --branch $Tag https://github.com/VirusTotal/yara.git $src
  if ($LASTEXITCODE -ne 0) { throw 'git clone of YARA failed' }
}
Write-Host ('YARA source: ' + (git -C $src log -1 --format='%H %ad'))
$ssl = Join-Path $Work 'openssl'
if (-not $NoOpenSsl -and -not (Test-Path (Join-Path $ssl 'Configure'))) {
  git clone --depth 1 --branch $OpenSslTag https://github.com/openssl/openssl.git $ssl
  if ($LASTEXITCODE -ne 0) { throw 'git clone of OpenSSL failed' }
}
foreach ($arch in @(@{Name = 'Win64'; Arg = 'x64'}, @{Name = 'Win32'; Arg = 'Win32'})) {
  $b = Join-Path $Work ('build-' + $arch.Name)
  $cmakeArgs = @('-S', $here, '-B', $b, '-G', 'Visual Studio 17 2022', '-A', $arch.Arg, ('-DYARA_SOURCE_DIR=' + $src))
  if (-not $NoOpenSsl) {
    $inst = Join-Path $Work ('openssl-' + $arch.Name)
    if (-not (Test-Path (Join-Path $inst 'lib\libcrypto.lib'))) {
      cmd /c ('"' + (Join-Path $here 'build-openssl.bat') + '" ' + $arch.Name + ' "' + $ssl + '" "' + $inst + '" "' + $vsPath + '"')
      if ($LASTEXITCODE -ne 0) { throw 'OpenSSL did not build' }
    }
    $cmakeArgs += ('-DYARA_OPENSSL_DIR=' + $inst)
  }
  cmake @cmakeArgs
  if ($LASTEXITCODE -ne 0) { throw 'cmake configure failed' }
  cmake --build $b --config Release
  if ($LASTEXITCODE -ne 0) { throw 'cmake build failed' }
  $target = Join-Path $Bin $arch.Name
  New-Item -ItemType Directory -Force $target | Out-Null
  Copy-Item (Join-Path $b 'Release\libyara.dll') $target -Force
  Write-Host ('written: ' + (Join-Path $target 'libyara.dll'))
}
# the licences go with the DLL
Copy-Item (Join-Path $src 'COPYING') (Join-Path $Bin 'LICENSE-YARA.txt') -Force
if (-not $NoOpenSsl) {
  Copy-Item (Join-Path $ssl 'LICENSE.txt') (Join-Path $Bin 'LICENSE-OPENSSL.txt') -Force
}
