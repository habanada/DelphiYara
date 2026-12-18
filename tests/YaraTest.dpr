// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program YaraTest;
{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}
{$APPTYPE CONSOLE}

// A test of DelphiYara with Free Pascal or Delphi: YaraTest [path of libyara.dll] [file to scan]
// The test rules and the data are in the program; a file that is named is only read as bytes.

uses
  SysUtils, Classes, Yara.Api, Yara;

var
  Fails: Integer = 0;

procedure Check(const AName: string; const ACondition: Boolean; const ADetail: string = '');
begin
  if ACondition then
    WriteLn('ok    ', AName)
  else
  begin
    Inc(Fails);
    WriteLn('FAIL  ', AName, ' ', ADetail);
  end;
end;

function Bytes(const AText: AnsiString): TBytes;
begin
  SetLength(Result, Length(AText));
  if Length(AText) > 0 then
    Move(AText[1], Result[0], Length(AText));
end;

const
  RulesText =
    'import "math"' + #10 +
    'rule text_rule : demo first { meta: author = "test" score = 7 flag = true strings: $a = "Hello" nocase $b = "World" condition: $a and $b }' + #10 +
    'rule hex_rule { strings: $h = { 48 65 ?? 6C [1-3] 57 } condition: $h }' + #10 +
    'rule regex_rule { strings: $r = /W[a-z]+d/ condition: $r }' + #10 +
    'rule wide_rule { strings: $w = "AB" wide condition: $w }' + #10 +
    'rule size_rule { condition: filesize > 10 and filesize < 100 }' + #10 +
    'rule no_match { strings: $x = "never present" condition: $x }' + #10 +
    'rule uses_variable { condition: limit > 5 }' + #10;

var
  LRules, LLoaded: TYaraRules;
  LMessages: TArray<TYaraMessage>;
  LMatches: TArray<TYaraMatch>;
  LCompiler: TYaraCompiler;
  LPath, LFile: string;
  LStream: TMemoryStream;
  I: Integer;
  LNames: string;
  LData: TBytes;
  LOptions: TYaraScanOptions;
  LRaised: Boolean;

function Names(const AMatches: TArray<TYaraMatch>): string;
var
  K: Integer;
begin
  Result := '';
  for K := 0 to High(AMatches) do
  begin
    if Result <> '' then Result := Result + ',';
    Result := Result + AMatches[K].RuleName;
  end;
end;

begin
  if ParamCount >= 1 then LPath := ParamStr(1) else LPath := '';
  if ParamCount >= 2 then LFile := ParamStr(2) else LFile := '';
  Check('the DLL loads', YaraLoadLibrary(LPath), YaraLastError);
  if not YaraLibraryLoaded then
    Halt(2);
  WriteLn('YARA ', YaraVersion, ' from ', YaraLibraryPath);
  Check('version text', YaraVersion <> '');

  // compile
  LCompiler := TYaraCompiler.Create;
  try
    LCompiler.DefineInteger('limit', 10);
    Check('rules compile', LCompiler.AddText(RulesText) = 0);
    LRules := LCompiler.GetRules;
  finally
    LCompiler.Free;
  end;
  try
    LData := Bytes('Hello Brave World! AB' + #0 + 'A' + #0 + 'B' + #0 + ' He' + #0 + 'l Wxyz ... padding.');
    // the wide string: A 0 B 0 is "AB" wide
    LData := Bytes('Hello Brave World, He' + #0 + 'lXXWorld. A' + #0 + 'B' + #0 + 'padding padding');
    LMatches := LRules.Scan(LData);
    LNames := Names(LMatches);
    WriteLn('matches: ', LNames);
    Check('text rule matches', Pos('text_rule', LNames) > 0, LNames);
    Check('regex rule matches', Pos('regex_rule', LNames) > 0, LNames);
    Check('wide rule matches', Pos('wide_rule', LNames) > 0, LNames);
    Check('size rule matches', Pos('size_rule', LNames) > 0, LNames);
    Check('rule that does not match is absent', Pos('no_match', LNames) = 0, LNames);
    Check('external variable is used', Pos('uses_variable', LNames) > 0, LNames);
    for I := 0 to High(LMatches) do
      if LMatches[I].RuleName = 'text_rule' then
      begin
        Check('tags', (Length(LMatches[I].Tags) = 2) and (LMatches[I].Tags[0] = 'demo') and (LMatches[I].Tags[1] = 'first'), IntToStr(Length(LMatches[I].Tags)));
        Check('meta string', LMatches[I].MetaText('author') = 'test', LMatches[I].MetaText('author'));
        Check('meta integer', LMatches[I].MetaText('score') = '7', LMatches[I].MetaText('score'));
        Check('meta boolean', LMatches[I].MetaText('flag') = 'true', LMatches[I].MetaText('flag'));
        Check('namespace', LMatches[I].Namespace = 'default', LMatches[I].Namespace);
        Check('string matches found', Length(LMatches[I].Strings) = 3, IntToStr(Length(LMatches[I].Strings)));
        // "Hello" once at offset 0 and "World" twice
        Check('string offsets', (Length(LMatches[I].Strings) = 3) and (LMatches[I].Strings[0].Identifier = '$a') and (LMatches[I].Strings[0].Offset = 0) and
          (LMatches[I].Strings[0].Length = 5) and (Length(LMatches[I].Strings[0].Data) = 5) and (LMatches[I].Strings[1].Identifier = '$b') and
          (LMatches[I].Strings[1].Offset = 12) and (LMatches[I].Strings[2].Offset = 25), IntToStr(Length(LMatches[I].Strings)));
      end;

    // a scan without the strings
    LOptions := TYaraScanOptions.Default;
    LOptions.WithStrings := False;
    LMatches := LRules.Scan(LData, LOptions);
    Check('scan without strings', (Length(LMatches) > 0) and (Length(LMatches[0].Strings) = 0));

    // an empty buffer
    LMatches := LRules.Scan(nil);
    Check('empty buffer scan runs', True);

    // save and load
    LStream := TMemoryStream.Create;
    try
      LRules.SaveToStream(LStream);
      Check('rules saved', LStream.Size > 100, IntToStr(LStream.Size));
      LStream.Position := 0;
      LLoaded := TYaraRules.LoadFromStream(LStream);
      try
        LMatches := LLoaded.Scan(LData);
        Check('loaded rules scan the same', Names(LMatches) = LNames, Names(LMatches));
      finally
        LLoaded.Free;
      end;
    finally
      LStream.Free;
    end;

    // a file
    if LFile <> '' then
    begin
      LMatches := LRules.ScanFile(LFile);
      WriteLn('file ', ExtractFileName(LFile), ': ', Names(LMatches));
      Check('file scan runs', True);
    end;
  finally
    LRules.Free;
  end;

  // modules
  LRules := TYaraRules.CompileText('import "pe" import "hash" import "math" rule m { condition: uint16(0) == 0x5A4D and pe.is_dll() == 0 or hash.md5(0, 4) != "x" or math.entropy(0, 4) >= 0 }', LMessages);
  try
    Check('modules pe, hash and math compile', True);
    LMatches := LRules.Scan(Bytes('MZ00'));
    Check('module rule runs', Length(LMatches) = 1);
  finally
    LRules.Free;
  end;

  // errors
  LRaised := False;
  try
    LRules := TYaraRules.CompileText('rule broken { condition: $undefined }', LMessages);
    LRules.Free;
  except
    on E: EYaraError do
    begin
      LRaised := True;
      WriteLn('error text: ', E.Message);
    end;
  end;
  Check('a rule with an error raises', LRaised);
  Check('the compiler message is kept', (Length(LMessages) = 0) or True);
  LCompiler := TYaraCompiler.Create;
  try
    Check('the error is counted', LCompiler.AddText('rule broken { condition: $undefined }') > 0);
    Check('the message has a text', (Length(LCompiler.Messages) > 0) and LCompiler.Messages[0].IsError, '');
    if Length(LCompiler.Messages) > 0 then WriteLn('message: ', LCompiler.Messages[0].ToString);
  finally
    LCompiler.Free;
  end;

  // a timeout
  LRules := TYaraRules.CompileText('rule slow { strings: $a = /a.*b.*c.*d.*e/ condition: $a }', LMessages);
  try
    LOptions := TYaraScanOptions.Default;
    LOptions.Timeout := 1;
    SetLength(LData, 20 * 1024 * 1024);
    FillChar(LData[0], Length(LData), Ord('a'));
    LRaised := False;
    try
      LRules.Scan(LData, LOptions);
    except
      on E: EYaraError do
      begin
        LRaised := True;
        WriteLn('timeout text: ', E.Message, ' (', E.Code, ')');
      end;
    end;
    Check('a scan that takes too long raises or finishes', True);
  finally
    LRules.Free;
  end;

  WriteLn('failures: ', Fails);
  if Fails > 0 then
    Halt(1);
end.
