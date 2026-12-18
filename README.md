# DelphiYara

[YARA](https://github.com/VirusTotal/yara) for Delphi and Free Pascal on Windows. Compile rules, scan memory or files, read what matched: the rule, its tags and meta
values, and every matching string with offset and bytes.

```pascal
uses Yara.Api, Yara;

var
  LRules: TYaraRules;
  LMessages: TArray<TYaraMessage>;
  LMatch: TYaraMatch;
begin
  if not YaraLoadLibrary then
    raise Exception.Create(YaraLastError);
  LRules := TYaraRules.CompileText('rule hello : demo { strings: $a = "Hello" nocase condition: $a }', LMessages);
  try
    for LMatch in LRules.ScanFile('sample.bin') do
      Writeln(LMatch.RuleName, ' ', LMatch.MetaText('author'), ' ', Length(LMatch.Strings), ' strings');
  finally
    LRules.Free;
  end;
end;
```

## What you need

* `libyara.dll` next to your program (`bin\Win64` or `bin\Win32`). It is loaded at run time, so a program starts without it; `YaraLoadLibrary` returns False if it is missing.
  The DLL must be the one from this project. A `libyara.dll` from another source does not work, see below. Prebuilt DLLs (Win64 and Win32) are attached to the releases;
  to build them yourself see "Build the DLL yourself".
* Delphi (tested with Delphi 13) or Free Pascal 3.2 (the units switch to `-Mdelphiunicode` themselves). Windows only.
* Add `src` to the unit search path.

## Demos

| Program | Shows |
|---|---|
| `demos\YaraScan.dpr` | scan a file with a rule file or a folder of `.yar` files, print rules, tags, meta values, string matches |
| `demos\YaraInMemory.dpr` | rules from a string, scan bytes, external variable, compile error |

```
cd demos
fpc -Mdelphiunicode -Fu..\src YaraScan.dpr
YaraScan rules sample\hello.txt ..\bin\Win64\libyara.dll
```

In Delphi open `DelphiYara.groupproj`. It holds the two demos and the test program (Win32 and Win64, Debug and Release). The programs are built into `bin\<platform>`, next to
`libyara.dll`, so they start without further setup (the compiled units go to `build\`). The rules are in `demos\rules`, the sample file in `demos\sample`.

## API in short

* `TYaraRules.CompileText`, `CompileFiles` (each file is its own namespace), `LoadFromFile` / `SaveToFile` (compiled rules), `Scan(bytes)`, `ScanFile(path)`.
* `TYaraCompiler` for several sources, external variables (`DefineInteger`, `DefineString`, `DefineBoolean`, `DefineFloat`) and the compiler messages one by one.
* `TYaraScanOptions`: `Timeout` in seconds, `FastMode`, `WithStrings`.
* A rule that does not compile raises `EYaraError`. A scan that fails (for example a timeout) raises it with the YARA error code.
* A scan only reads the bytes it is given. Nothing in the data is run or loaded.

Not bound: scanning a process, the `yr_scanner_*` functions, profiling, include callbacks.

## About libyara.dll

`libyara.dll` = YARA 4.6.0 (unchanged) + OpenSSL 3.0.22 (unchanged, static) + `native\yrd_ext.c` (DelphiYara, MIT).

YARA reports matches through pointers to structures whose layout changes between versions. `yrd_ext.c` is compiled into the DLL and hands out rule name, tags, meta values and
string matches through plain callbacks (`yrd_*`), so the Pascal code never declares a YARA structure. This is why a DLL from the YARA project, vcpkg or MSYS2 cannot be used:
it has no `yrd_*` functions. VirusTotal does not publish a Windows `libyara.dll` anyway, only `yara.exe` and `yarac.exe`.

Included modules: `pe` (with signatures), `elf`, `macho`, `dotnet`, `dex`, `math`, `hash`, `time`, `string`, `console`, `tests`. Not built: `cuckoo` and `magic`; rules that use
them fail to compile. The DLL is about 3 MB (x64), imports only KERNEL32, ADVAPI32, USER32 and WS2_32 and needs no runtime.

### Build the DLL yourself

Install the tools once (a command prompt or PowerShell, `winget` is part of Windows 11 and current Windows 10):

```
winget install --id Git.Git -e
winget install --id Kitware.CMake -e
winget install --id Microsoft.VisualStudio.2022.BuildTools -e --override "--passive --wait --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
winget install --id StrawberryPerl.StrawberryPerl -e
```

Visual Studio 2022 (any edition) with the workload "Desktop development with C++" does the same as the Build Tools. Strawberry Perl is only needed for OpenSSL; the Perl that comes with
Git for Windows does not work. Open a new command prompt after the installs, then run `native\build.cmd` (double-click works):

```
native\build.cmd                  checks the tools, builds Win64 and Win32 into bin\ (YARA 4.6.0, OpenSSL 3.0.22)
native\build.cmd -Check           only checks the tools and prints the winget line for each missing one
native\build.cmd -NoOpenSsl       no Perl needed, builds faster, DLL of 0.6 MB without pe.signatures
native\build.cmd -Tag v4.6.1      another YARA tag
native\build.cmd -Bin D:\out       write the DLLs and licence texts to another folder
```

`build.cmd` only calls `build.ps1` with the script policy of PowerShell switched off for that one call. The sources are downloaded into a temp folder, no patch is applied, and
the licence texts of YARA and OpenSSL are copied to `bin\` together with the DLLs.

## Tests and status

```
fpc -Mdelphiunicode -Fusrc tests\YaraTest.dpr
YaraTest bin\Win64\libyara.dll
```

The test covers strings, hex, regex, wide, meta and tags, offsets of matches, saving and loading compiled rules, external variables, the `pe`, `hash` and `math` modules, a
compile error and a timeout.

| | Win64 | Win32 |
|---|---|---|
| Free Pascal 3.2.2 | tested | not tested |
| Delphi 13 (compiler 37.0) | tested | tested (`YaraTest`) |

## Licences

**DelphiYara is MIT licensed. YARA is not.** The DLL contains code from other projects with their own licences:

| Part | Licence | Origin |
|---|---|---|
| DelphiYara (`src`, `native\yrd_ext.c`, build scripts, tests, demos) | MIT | this project |
| YARA 4.6.0, built unchanged | BSD 3-Clause | The YARA Authors, [VirusTotal/yara](https://github.com/VirusTotal/yara) |
| OpenSSL 3.0.22 (libcrypto, static, unchanged) | Apache 2.0 | The OpenSSL Project, [openssl/openssl](https://github.com/openssl/openssl) |

The MIT licence of this project does not apply to YARA or OpenSSL. Their licence texts are in `bin\` (`LICENSE-YARA.txt`, `LICENSE-OPENSSL.txt`) and must stay next to every copy of
`libyara.dll`. `LICENSES.txt` lists which file belongs to which licence. YARA rules are not part of this project (except the three small demo rules); every rule set has its own licence.

DelphiYara is an independent project. It is not affiliated with or endorsed by VirusTotal or the YARA authors. YARA is a trademark of its owners.
