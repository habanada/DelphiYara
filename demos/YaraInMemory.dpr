// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
(*
   DelphiYara demo: rules from a string, data from memory, an external variable, a rule with an error.   MIT License.

     YaraInMemory [path of libyara.dll]

   Delphi: add ..\src to the unit search path. Free Pascal: fpc -Fu..\src YaraInMemory.dpr
*)
program YaraInMemory;

{$APPTYPE CONSOLE}
{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF},
  Yara.Api, Yara;

const
  RuleText =
    'rule greeting : demo' + sLineBreak +
    '{' + sLineBreak +
    '  meta: author = "demo"' + sLineBreak +
    '  strings: $a = "Hello" nocase' + sLineBreak +
    '  condition: $a' + sLineBreak +
    '}' + sLineBreak +
    'rule size_limit' + sLineBreak +
    '{' + sLineBreak +
    '  condition: filesize > max_size' + sLineBreak +
    '}';

var
  LDll: string;
  LCompiler: TYaraCompiler;
  LRules: TYaraRules;
  LMatches: TArray<TYaraMatch>;
  LMatch: TYaraMatch;
  LMessages: TArray<TYaraMessage>;
begin
  LDll := '';
  if ParamCount >= 1 then
    LDll := ParamStr(1);
  if not YaraLoadLibrary(LDll) then
  begin
    Writeln('error: ', YaraLastError);
    Halt(1);
  end;
  Writeln('YARA ', YaraVersion);

  // 1. Compile with TYaraCompiler (needed for an external variable) and scan bytes.
  LCompiler := TYaraCompiler.Create;
  try
    LCompiler.DefineInteger('max_size', 10);
    if LCompiler.AddText(RuleText) <> 0 then
      raise Exception.Create('the demo rules do not compile');
    LRules := LCompiler.GetRules;
  finally
    LCompiler.Free;
  end;
  try
    LMatches := LRules.Scan(TEncoding.UTF8.GetBytes('Say hello to the world.'));
    Writeln('"Say hello to the world." (23 bytes), max_size = 10:');
    for LMatch in LMatches do
      Writeln('  ', LMatch.RuleName, '  author=', LMatch.MetaText('author'));

    LRules.DefineInteger('max_size', 100);
    LMatches := LRules.Scan(TEncoding.UTF8.GetBytes('Say hello to the world.'));
    Writeln('same data, max_size = 100:');
    for LMatch in LMatches do
      Writeln('  ', LMatch.RuleName);
  finally
    LRules.Free;
  end;

  // 2. A rule with an error: EYaraError, and the messages say where.
  try
    LRules := TYaraRules.CompileText('rule broken { condition: $missing }', LMessages);
    LRules.Free;
  except
    on E: EYaraError do
      Writeln('compile error (expected): ', E.Message);
  end;
  YaraUnloadLibrary;
end.
