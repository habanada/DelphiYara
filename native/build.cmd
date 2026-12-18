@echo off
rem SPDX-License-Identifier: MIT
rem Copyright (c) 2026 Selahattin Erkoc
rem Builds libyara.dll for DelphiYara: checks git, CMake, Visual Studio C++ tools and Perl, then calls build.ps1.
rem   build.cmd                 with OpenSSL (pe.signatures work), needs Perl
rem   build.cmd -NoOpenSsl      without OpenSSL, needs no Perl
rem   build.cmd -Check          only check the tools
rem Other parameters of build.ps1 (-Tag, -Work, -Bin) can be added. The script policy of PowerShell does not matter here.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0build.ps1" %*
if errorlevel 1 (
  echo.
  echo The build did not finish. Read the messages above.
  pause
  exit /b 1
)
echo.
echo Done. libyara.dll is in the bin folder of DelphiYara.
pause
