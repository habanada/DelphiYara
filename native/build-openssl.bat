@echo off
rem SPDX-License-Identifier: MIT
rem Copyright (c) 2026 Selahattin Erkoc
rem Builds OpenSSL (libcrypto only is used) as a static library with the static C runtime (/MT), the same runtime as libyara.dll.
rem   build-openssl.bat <Win64|Win32> <source folder of OpenSSL> <install folder> [Visual Studio folder]
rem Needs the C++ tools of Visual Studio 2022 and a native Windows Perl in the PATH (Strawberry Perl; the Perl of Git for Windows does not work). No assembler: "no-asm".
rem Without the fourth parameter the folder of Visual Studio is looked up with vswhere. build.ps1 passes it.
setlocal
if "%~3"=="" (
  echo This file is a helper of build.ps1 and is not started by hand. Run build.cmd instead.
  echo Usage: build-openssl.bat ^<Win64^|Win32^> ^<source folder of OpenSSL^> ^<install folder^> [Visual Studio folder]
  exit /b 1
)
set ARCH=%~1
set SRC=%~2
set DEST=%~3
set VSDIR=%~4
if "%VSDIR%"=="" (
  for /f "usebackq delims=" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -version [17.0^,18.0^) -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set VSDIR=%%i
)
if "%VSDIR%"=="" (echo Visual Studio 2022 with the C++ tools was not found.& exit /b 1)
if "%ARCH%"=="Win64" (set VCARCH=x64& set TARGET=VC-WIN64A) else (set VCARCH=x86& set TARGET=VC-WIN32)
call "%VSDIR%\VC\Auxiliary\Build\vcvarsall.bat" %VCARCH% || exit /b 1
set WORK=%SRC%-%ARCH%
if exist "%WORK%" rmdir /s /q "%WORK%"
xcopy /e /i /q "%SRC%" "%WORK%" >nul || exit /b 1
cd /d "%WORK%" || exit /b 1
perl Configure %TARGET% no-asm no-shared no-tests no-dso no-module no-legacy no-ssl no-comp no-engine --prefix=%DEST% --openssldir=%DEST%\ssl /MT || exit /b 1
nmake build_libs || exit /b 1
if not exist "%DEST%\lib" mkdir "%DEST%\lib"
if not exist "%DEST%\include" xcopy /e /i /q include "%DEST%\include" >nul
copy /y libcrypto.lib "%DEST%\lib\" >nul || exit /b 1
if exist include\openssl\configuration.h copy /y include\openssl\configuration.h "%DEST%\include\openssl\" >nul
if exist include\openssl\opensslv.h copy /y include\openssl\opensslv.h "%DEST%\include\openssl\" >nul
exit /b 0
