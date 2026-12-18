// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
(*
   DelphiYara demo: scan a file with a rule file or a folder of rule files.   MIT License.

     YaraScan <rules.yar | folder with *.yar> <file to scan> [path of libyara.dll]

   Without the third parameter libyara.dll is looked for next to this program, then in the
   environment variable DELPHIYARA_DLL.

   Delphi: add ..\src to the unit search path. Free Pascal: fpc -Fu..\src YaraScan.dpr
*)
program YaraScan;

{$APPTYPE CONSOLE}
{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}

uses
  {$IFDEF FPC}SysUtils{$ELSE}System.SysUtils{$ENDIF},
  Yara.Api, Yara;

function HexPreview(const AData: TBytes; const AMax: Integer): string;
var
  I, N: Integer;
begin
  Result := '';
  N := Length(AData);
  if N > AMax then
    N := AMax;
  for I := 0 to N - 1 do
    Result := Result + IntToHex(AData[I], 2) + ' ';
  Result := Trim(Result);
  if Length(AData) > AMax then
    Result := Result + ' ...';
end;

function FindRuleFiles(const APath: string): TArray<string>;
var
  LSearch: TSearchRec;
  LFolder: string;
  LCount: Integer;
begin
  SetLength(Result, 0);
  if not DirectoryExists(APath) then
  begin
    SetLength(Result, 1);
    Result[0] := APath;
    Exit;
  end;
  LFolder := IncludeTrailingPathDelimiter(APath);
  LCount := 0;
  if FindFirst(LFolder + '*.yar', faAnyFile, LSearch) = 0 then
  try
    repeat
      SetLength(Result, LCount + 1);
      Result[LCount] := LFolder + LSearch.Name;
      Inc(LCount);
    until FindNext(LSearch) <> 0;
  finally
    FindClose(LSearch);
  end;
end;

var
  LFiles: TArray<string>;
  LNames: array of string;
  LMessages: TArray<TYaraMessage>;
  LRules: TYaraRules;
  LMatches: TArray<TYaraMatch>;
  LOptions: TYaraScanOptions;
  LDll: string;
  I, J: Integer;
  LMatch: TYaraMatch;
  LString: TYaraStringMatch;
  LMessage: TYaraMessage;
begin
  if ParamCount < 2 then
  begin
    Writeln('usage: YaraScan <rules.yar | folder with *.yar> <file to scan> [path of libyara.dll]');
    Halt(2);
  end;
  LDll := '';
  if ParamCount >= 3 then
    LDll := ParamStr(3);
  if not YaraLoadLibrary(LDll) then
  begin
    Writeln('error: ', YaraLastError);
    Halt(1);
  end;
  Writeln('YARA ', YaraVersion);
  try
    LFiles := FindRuleFiles(ParamStr(1));
    if Length(LFiles) = 0 then
    begin
      Writeln('error: no rule files (*.yar) in ', ParamStr(1));
      Halt(1);
    end;
    SetLength(LNames, Length(LFiles));
    for I := 0 to High(LFiles) do
      LNames[I] := LFiles[I];
    LRules := TYaraRules.CompileFiles(LNames, LMessages);
    try
      for LMessage in LMessages do
        Writeln(LMessage.ToString);
      LOptions := TYaraScanOptions.Default;
      LOptions.WithStrings := True;
      LMatches := LRules.ScanFile(ParamStr(2), LOptions);
    finally
      LRules.Free;
    end;
    Writeln(Length(LMatches), ' rule(s) matched ', ParamStr(2));
    for I := 0 to High(LMatches) do
    begin
      LMatch := LMatches[I];
      Write('  ', LMatch.RuleName);
      for J := 0 to High(LMatch.Tags) do
        Write(' #', LMatch.Tags[J]);
      Writeln;
      if LMatch.MetaText('description') <> '' then
        Writeln('    ', LMatch.MetaText('description'));
      for LString in LMatch.Strings do
        Writeln('    ', LString.Identifier, ' at offset ', LString.Offset, ': ', HexPreview(LString.Data, 16));
    end;
  except
    on E: EYaraError do
    begin
      Writeln('error: ', E.Message);
      Halt(1);
    end;
  end;
end.
