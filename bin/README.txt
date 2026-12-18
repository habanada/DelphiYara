libyara.dll - what it is
========================

Win64\libyara.dll and Win32\libyara.dll are built by native\build.ps1. They contain:

  YARA 4.6.0          BSD 3-Clause   (c) The YARA Authors      LICENSE-YARA.txt     unchanged source
  OpenSSL 3.0.22      Apache 2.0     (c) The OpenSSL Project   LICENSE-OPENSSL.txt  unchanged source, static
  yrd_ext.c           MIT            (c) 2026 Selahattin Erkoc  ..\LICENSE          DelphiYara helper functions

The DLL only works with DelphiYara. A libyara.dll from somewhere else does not have the
yrd_* functions that the Pascal code calls.

Keep LICENSE-YARA.txt and LICENSE-OPENSSL.txt next to the DLL when you pass it on.
See ..\LICENSES.txt for the full picture.
