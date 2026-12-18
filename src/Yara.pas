// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
(*
   DelphiYara  |  MIT License
   YARA for Delphi: compile rules (from text or files), scan memory or files, read what matched (rule, tags, meta values, strings with offsets).

     var
       LRules: TYaraRules;
       LMessages: TArray<TYaraMessage>;
       LMatches: TArray<TYaraMatch>;
     begin
       if not YaraLoadLibrary then raise Exception.Create(YaraLastError);
       LRules := TYaraRules.CompileText('rule hello { strings: $a = "Hello" nocase condition: $a }', LMessages);
       try
         LMatches := LRules.Scan(TFile.ReadAllBytes('sample.bin'));
       finally
         LRules.Free;
       end;
     end;

   Nothing is started or loaded from the scanned data: a scan only reads the bytes it is given.
*)
unit Yara;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}

interface

uses
  {$IFDEF FPC}SysUtils, Classes, Generics.Collections{$ELSE}System.SysUtils, System.Classes, System.Generics.Collections{$ENDIF},
  Yara.Api;

type
  EYaraError = class(Exception)
  private
    FCode: Integer;
  public
    constructor CreateCode(const ACode: Integer; const AText: string = '');
    // the number of YARA (error.h), 0 when the error is not from YARA
    property Code: Integer read FCode;
  end;

  TYaraMetaKind = (ymkInteger, ymkString, ymkBoolean);

  TYaraMeta = record
    Name: string;
    Kind: TYaraMetaKind;
    Number: Int64;
    Text: string;
    // the value as text (for a boolean "true" or "false")
    function ValueText: string;
  end;

  TYaraStringMatch = record
    // the identifier of the string in the rule, for example $a
    Identifier: string;
    // the offset in the data that was scanned
    Offset: Int64;
    Length: Integer;
    // the first bytes of the match (not more than YARA keeps, 512 by default)
    Data: TBytes;
  end;

  TYaraMatch = record
    Namespace: string;
    RuleName: string;
    Tags: TArray<string>;
    Meta: TArray<TYaraMeta>;
    Strings: TArray<TYaraStringMatch>;
    IsGlobal: Boolean;
    // the text of a meta value ('' when the rule has none of that name)
    function MetaText(const AName: string): string;
  end;

  TYaraMessage = record
    IsError: Boolean;
    FileName: string;
    Line: Integer;
    Text: string;
    function ToString: string;
  end;

  TYaraScanOptions = record
    // seconds; 0 means no limit
    Timeout: Integer;
    // do not look for every match of a string, one is enough for the rule
    FastMode: Boolean;
    // also report the strings that matched (offsets and bytes); costs a little time
    WithStrings: Boolean;
    class function Default: TYaraScanOptions; static;
  end;

  TYaraRules = class
  private
    FHandle: PYrRules;
    constructor CreateFromHandle(const AHandle: PYrRules);
  public
    destructor Destroy; override;
    // Compiles rules from text. A rule that does not compile raises EYaraError; AMessages holds the errors and the warnings of the compiler either way.
    class function CompileText(const ASource: string; out AMessages: TArray<TYaraMessage>; const ANamespace: string = ''): TYaraRules; static;
    // Compiles rule files (UTF-8 or ASCII text); every file is its own namespace unless ASingleNamespace is set.
    class function CompileFiles(const APaths: array of string; out AMessages: TArray<TYaraMessage>; const ASingleNamespace: Boolean = False): TYaraRules; static;
    class function LoadFromStream(const AStream: TStream): TYaraRules; static;
    class function LoadFromFile(const APath: string): TYaraRules; static;
    procedure SaveToStream(const AStream: TStream);
    procedure SaveToFile(const APath: string);
    // The rules that match the bytes. Raises EYaraError for a scan that failed (for example a timeout).
    function Scan(const AData: TBytes; const AOptions: TYaraScanOptions): TArray<TYaraMatch>; overload;
    function Scan(const AData: TBytes): TArray<TYaraMatch>; overload;
    function ScanFile(const APath: string; const AOptions: TYaraScanOptions): TArray<TYaraMatch>; overload;
    function ScanFile(const APath: string): TArray<TYaraMatch>; overload;
    // external variables that the rules name (they must be declared when the rules were compiled: see TYaraCompiler)
    procedure DefineInteger(const AName: string; const AValue: Int64);
    procedure DefineBoolean(const AName: string; const AValue: Boolean);
    procedure DefineFloat(const AName: string; const AValue: Double);
    procedure DefineString(const AName, AValue: string);
    property Handle: PYrRules read FHandle;
  end;

  // For more control than CompileText: several sources, external variables, the messages one by one.
  TYaraCompiler = class
  private
    FHandle: PYrCompiler;
    FMessages: TList<TYaraMessage>;
  public
    constructor Create;
    destructor Destroy; override;
    // Adds rules; returns the number of errors in them (0 = all good). The text of the errors is in Messages.
    function AddText(const ASource: string; const ANamespace: string = ''): Integer;
    function AddFile(const APath: string; const ANamespace: string = ''): Integer;
    procedure DefineInteger(const AName: string; const AValue: Int64);
    procedure DefineBoolean(const AName: string; const AValue: Boolean);
    procedure DefineFloat(const AName: string; const AValue: Double);
    procedure DefineString(const AName, AValue: string);
    // The compiled rules (the caller frees them). Raises EYaraError when a rule had an error.
    function GetRules: TYaraRules;
    function Messages: TArray<TYaraMessage>;
    function ErrorCount: Integer;
  end;

// The version of YARA that is inside libyara.dll, for example "4.6.0" ('' when the DLL is not loaded).
function YaraVersion: string;

implementation

uses
  {$IFDEF FPC}Windows{$ELSE}Winapi.Windows{$ENDIF};

function CText(const AText: PAnsiChar): string;
var
  LUtf8: UTF8String;
begin
  if AText = nil then
    Exit('');
  LUtf8 := UTF8String(AText);
  Result := UTF8ToString(LUtf8);
end;

function ToUtf8(const AText: string): UTF8String;
begin
  Result := UTF8Encode(AText);
end;

procedure RequireLibrary;
begin
  if not YaraLibraryLoaded then
    raise EYaraError.CreateCode(0, 'libyara.dll is not loaded: ' + YaraLastError);
end;

function YaraVersion: string;
begin
  if YaraLibraryLoaded then
    Result := CText(yrd_yara_version())
  else
    Result := '';
end;

{ EYaraError }

constructor EYaraError.CreateCode(const ACode: Integer; const AText: string);
begin
  if AText <> '' then
    inherited Create(AText)
  else
    inherited Create(YaraErrorText(ACode));
  FCode := ACode;
end;

{ TYaraMeta }

function TYaraMeta.ValueText: string;
begin
  case Kind of
    ymkInteger: Result := IntToStr(Number);
    ymkBoolean: if Number <> 0 then Result := 'true' else Result := 'false';
  else
    Result := Text;
  end;
end;

{ TYaraMatch }

function TYaraMatch.MetaText(const AName: string): string;
var
  I: Integer;
begin
  for I := 0 to High(Meta) do
    if SameText(Meta[I].Name, AName) then
      Exit(Meta[I].ValueText);
  Result := '';
end;

{ TYaraMessage }

function TYaraMessage.ToString: string;
begin
  if IsError then Result := 'error' else Result := 'warning';
  if FileName <> '' then
    Result := Result + ' ' + ExtractFileName(FileName);
  if Line > 0 then
    Result := Result + '(' + IntToStr(Line) + ')';
  Result := Result + ': ' + Text;
end;

{ TYaraScanOptions }

class function TYaraScanOptions.Default: TYaraScanOptions;
begin
  Result.Timeout := 60;
  Result.FastMode := False;
  Result.WithStrings := True;
end;

{ callbacks (called by libyara.dll; they run in the thread that scans) }

procedure CompilerMessage(ErrorLevel: Integer; FileName: PAnsiChar; LineNumber: Integer; Rule: PYrRule; Message: PAnsiChar; UserData: Pointer); cdecl;
var
  LMessage: TYaraMessage;
begin
  LMessage.IsError := ErrorLevel = COMPILER_LEVEL_ERROR;
  LMessage.FileName := CText(FileName);
  LMessage.Line := LineNumber;
  LMessage.Text := CText(Message);
  TList<TYaraMessage>(UserData).Add(LMessage);
end;

type
  TScanCollector = class
    Matches: TList<TYaraMatch>;
    WithStrings: Boolean;
    Current: TYaraMatch;
    CurrentStrings: TList<TYaraStringMatch>;
    CurrentTags: TList<string>;
    CurrentMeta: TList<TYaraMeta>;
  end;

procedure CollectTag(Text: PAnsiChar; UserData: Pointer); cdecl;
begin
  TScanCollector(UserData).CurrentTags.Add(CText(Text));
end;

procedure CollectMeta(Name: PAnsiChar; MetaType: Integer; Number: Int64; Text: PAnsiChar; UserData: Pointer); cdecl;
var
  LMeta: TYaraMeta;
begin
  LMeta.Name := CText(Name);
  LMeta.Number := Number;
  LMeta.Text := '';
  case MetaType of
    META_TYPE_INTEGER: LMeta.Kind := ymkInteger;
    META_TYPE_BOOLEAN: LMeta.Kind := ymkBoolean;
  else
    begin
      LMeta.Kind := ymkString;
      LMeta.Text := CText(Text);
    end;
  end;
  TScanCollector(UserData).CurrentMeta.Add(LMeta);
end;

procedure CollectString(StringIdentifier: PAnsiChar; Offset: Int64; MatchLength: Integer; Data: PByte; DataLength: Integer; XorKey: Integer; UserData: Pointer); cdecl;
var
  LMatch: TYaraStringMatch;
begin
  LMatch.Identifier := CText(StringIdentifier);
  LMatch.Offset := Offset;
  LMatch.Length := MatchLength;
  SetLength(LMatch.Data, 0);
  if (Data <> nil) and (DataLength > 0) then
  begin
    SetLength(LMatch.Data, DataLength);
    Move(Data^, LMatch.Data[0], DataLength);
  end;
  TScanCollector(UserData).CurrentStrings.Add(LMatch);
end;

function ScanMessage(Context: PYrScanContext; Message: Integer; MessageData: Pointer; UserData: Pointer): Integer; cdecl;
var
  LCollector: TScanCollector;
  LRule: PYrRule;
begin
  Result := CALLBACK_CONTINUE;
  if Message <> CALLBACK_MSG_RULE_MATCHING then
    Exit;
  LCollector := TScanCollector(UserData);
  LRule := PYrRule(MessageData);
  LCollector.Current := Default(TYaraMatch);
  LCollector.Current.RuleName := CText(yrd_rule_identifier(LRule));
  LCollector.Current.Namespace := CText(yrd_rule_namespace(LRule));
  LCollector.Current.IsGlobal := (yrd_rule_flags(LRule) and RULE_FLAGS_GLOBAL) <> 0;
  LCollector.CurrentTags.Clear;
  LCollector.CurrentMeta.Clear;
  LCollector.CurrentStrings.Clear;
  yrd_rule_tags(LRule, CollectTag, LCollector);
  yrd_rule_metas(LRule, CollectMeta, LCollector);
  if LCollector.WithStrings then
    yrd_rule_matches(Context, LRule, CollectString, LCollector);
  LCollector.Current.Tags := LCollector.CurrentTags.ToArray;
  LCollector.Current.Meta := LCollector.CurrentMeta.ToArray;
  LCollector.Current.Strings := LCollector.CurrentStrings.ToArray;
  LCollector.Matches.Add(LCollector.Current);
end;

function StreamRead(Buffer: Pointer; Size, Count: NativeUInt; UserData: Pointer): NativeUInt; cdecl;
begin
  if (Size = 0) or (Count = 0) then
    Exit(0);
  Result := NativeUInt(TStream(UserData).Read(Buffer^, Integer(Size * Count))) div Size;
end;

function StreamWrite(Buffer: Pointer; Size, Count: NativeUInt; UserData: Pointer): NativeUInt; cdecl;
begin
  if (Size = 0) or (Count = 0) then
    Exit(0);
  Result := NativeUInt(TStream(UserData).Write(Buffer^, Integer(Size * Count))) div Size;
end;

{ TYaraRules }

constructor TYaraRules.CreateFromHandle(const AHandle: PYrRules);
begin
  inherited Create;
  FHandle := AHandle;
end;

destructor TYaraRules.Destroy;
begin
  if (FHandle <> nil) and YaraLibraryLoaded then
    yr_rules_destroy(FHandle);
  FHandle := nil;
  inherited Destroy;
end;

class function TYaraRules.CompileText(const ASource: string; out AMessages: TArray<TYaraMessage>; const ANamespace: string): TYaraRules;
var
  LCompiler: TYaraCompiler;
begin
  LCompiler := TYaraCompiler.Create;
  try
    LCompiler.AddText(ASource, ANamespace);
    AMessages := LCompiler.Messages;
    Result := LCompiler.GetRules;
  finally
    LCompiler.Free;
  end;
end;

class function TYaraRules.CompileFiles(const APaths: array of string; out AMessages: TArray<TYaraMessage>; const ASingleNamespace: Boolean): TYaraRules;
var
  LCompiler: TYaraCompiler;
  I: Integer;
begin
  LCompiler := TYaraCompiler.Create;
  try
    for I := 0 to High(APaths) do
      if ASingleNamespace then
        LCompiler.AddFile(APaths[I])
      else
        LCompiler.AddFile(APaths[I], ChangeFileExt(ExtractFileName(APaths[I]), ''));
    AMessages := LCompiler.Messages;
    Result := LCompiler.GetRules;
  finally
    LCompiler.Free;
  end;
end;

class function TYaraRules.LoadFromStream(const AStream: TStream): TYaraRules;
var
  LStream: TYrStream;
  LHandle: PYrRules;
  LCode: Integer;
begin
  RequireLibrary;
  LStream.UserData := AStream;
  LStream.Read := StreamRead;
  LStream.Write := nil;
  LCode := yr_rules_load_stream(@LStream, LHandle);
  if LCode <> ERROR_SUCCESS then
    raise EYaraError.CreateCode(LCode);
  Result := TYaraRules.CreateFromHandle(LHandle);
end;

class function TYaraRules.LoadFromFile(const APath: string): TYaraRules;
var
  LStream: TFileStream;
begin
  LStream := TFileStream.Create(APath, fmOpenRead or fmShareDenyWrite);
  try
    Result := LoadFromStream(LStream);
  finally
    LStream.Free;
  end;
end;

procedure TYaraRules.SaveToStream(const AStream: TStream);
var
  LStream: TYrStream;
  LCode: Integer;
begin
  RequireLibrary;
  LStream.UserData := AStream;
  LStream.Read := nil;
  LStream.Write := StreamWrite;
  LCode := yr_rules_save_stream(FHandle, @LStream);
  if LCode <> ERROR_SUCCESS then
    raise EYaraError.CreateCode(LCode);
end;

procedure TYaraRules.SaveToFile(const APath: string);
var
  LStream: TFileStream;
begin
  LStream := TFileStream.Create(APath, fmCreate);
  try
    SaveToStream(LStream);
  finally
    LStream.Free;
  end;
end;

function TYaraRules.Scan(const AData: TBytes; const AOptions: TYaraScanOptions): TArray<TYaraMatch>;
var
  LCollector: TScanCollector;
  LFlags, LCode: Integer;
  LBuffer: Pointer;
  LDummy: Byte;
begin
  RequireLibrary;
  LCollector := TScanCollector.Create;
  try
    LCollector.Matches := TList<TYaraMatch>.Create;
    LCollector.CurrentStrings := TList<TYaraStringMatch>.Create;
    LCollector.CurrentTags := TList<string>.Create;
    LCollector.CurrentMeta := TList<TYaraMeta>.Create;
    LCollector.WithStrings := AOptions.WithStrings;
    LFlags := 0;
    if AOptions.FastMode then
      LFlags := LFlags or SCAN_FLAGS_FAST_MODE;
    // an empty buffer is allowed: YARA still evaluates conditions that do not need data
    if Length(AData) > 0 then
      LBuffer := @AData[0]
    else
    begin
      LDummy := 0;
      LBuffer := @LDummy;
    end;
    try
      LCode := yr_rules_scan_mem(FHandle, LBuffer, Length(AData), LFlags, ScanMessage, LCollector, AOptions.Timeout);
      if LCode <> ERROR_SUCCESS then
        raise EYaraError.CreateCode(LCode);
      Result := LCollector.Matches.ToArray;
    finally
      LCollector.Matches.Free;
      LCollector.CurrentStrings.Free;
      LCollector.CurrentTags.Free;
      LCollector.CurrentMeta.Free;
    end;
  finally
    LCollector.Free;
  end;
end;

function TYaraRules.Scan(const AData: TBytes): TArray<TYaraMatch>;
begin
  Result := Scan(AData, TYaraScanOptions.Default);
end;

function TYaraRules.ScanFile(const APath: string; const AOptions: TYaraScanOptions): TArray<TYaraMatch>;
var
  LStream: TFileStream;
  LData: TBytes;
begin
  // the file is read here (a path with letters outside of ANSI would not reach the DLL)
  LStream := TFileStream.Create(APath, fmOpenRead or fmShareDenyNone);
  try
    SetLength(LData, LStream.Size);
    if Length(LData) > 0 then
      LStream.ReadBuffer(LData[0], Length(LData));
  finally
    LStream.Free;
  end;
  Result := Scan(LData, AOptions);
end;

function TYaraRules.ScanFile(const APath: string): TArray<TYaraMatch>;
begin
  Result := ScanFile(APath, TYaraScanOptions.Default);
end;

procedure TYaraRules.DefineInteger(const AName: string; const AValue: Int64);
var
  LCode: Integer;
  LName: UTF8String;
begin
  RequireLibrary;
  LName := ToUtf8(AName);
  LCode := yr_rules_define_integer_variable(FHandle, PAnsiChar(LName), AValue);
  if LCode <> ERROR_SUCCESS then
    raise EYaraError.CreateCode(LCode);
end;

procedure TYaraRules.DefineBoolean(const AName: string; const AValue: Boolean);
var
  LCode: Integer;
  LName: UTF8String;
begin
  RequireLibrary;
  LName := ToUtf8(AName);
  LCode := yr_rules_define_boolean_variable(FHandle, PAnsiChar(LName), Ord(AValue));
  if LCode <> ERROR_SUCCESS then
    raise EYaraError.CreateCode(LCode);
end;

procedure TYaraRules.DefineFloat(const AName: string; const AValue: Double);
var
  LCode: Integer;
  LName: UTF8String;
begin
  RequireLibrary;
  LName := ToUtf8(AName);
  LCode := yr_rules_define_float_variable(FHandle, PAnsiChar(LName), AValue);
  if LCode <> ERROR_SUCCESS then
    raise EYaraError.CreateCode(LCode);
end;

procedure TYaraRules.DefineString(const AName, AValue: string);
var
  LCode: Integer;
  LName, LValue: UTF8String;
begin
  RequireLibrary;
  LName := ToUtf8(AName);
  LValue := ToUtf8(AValue);
  LCode := yr_rules_define_string_variable(FHandle, PAnsiChar(LName), PAnsiChar(LValue));
  if LCode <> ERROR_SUCCESS then
    raise EYaraError.CreateCode(LCode);
end;

{ TYaraCompiler }

constructor TYaraCompiler.Create;
var
  LCode: Integer;
begin
  inherited Create;
  RequireLibrary;
  FMessages := TList<TYaraMessage>.Create;
  LCode := yr_compiler_create(FHandle);
  if LCode <> ERROR_SUCCESS then
    raise EYaraError.CreateCode(LCode);
  yr_compiler_set_callback(FHandle, CompilerMessage, FMessages);
end;

destructor TYaraCompiler.Destroy;
begin
  if (FHandle <> nil) and YaraLibraryLoaded then
    yr_compiler_destroy(FHandle);
  FHandle := nil;
  FMessages.Free;
  inherited Destroy;
end;

function TYaraCompiler.AddText(const ASource: string; const ANamespace: string): Integer;
var
  LSource, LNamespace: UTF8String;
begin
  LSource := ToUtf8(ASource);
  LNamespace := ToUtf8(ANamespace);
  if ANamespace = '' then
    Result := yr_compiler_add_string(FHandle, PAnsiChar(LSource), nil)
  else
    Result := yr_compiler_add_string(FHandle, PAnsiChar(LSource), PAnsiChar(LNamespace));
end;

function TYaraCompiler.AddFile(const APath: string; const ANamespace: string): Integer;
var
  LStream: TFileStream;
  LData: TBytes;
  LNamespace: UTF8String;
begin
  LStream := TFileStream.Create(APath, fmOpenRead or fmShareDenyNone);
  try
    SetLength(LData, LStream.Size);
    if Length(LData) > 0 then
      LStream.ReadBuffer(LData[0], Length(LData));
  finally
    LStream.Free;
  end;
  LNamespace := ToUtf8(ANamespace);
  if Length(LData) = 0 then
    Exit(0);
  if ANamespace = '' then
    Result := yr_compiler_add_bytes(FHandle, @LData[0], Length(LData), nil)
  else
    Result := yr_compiler_add_bytes(FHandle, @LData[0], Length(LData), PAnsiChar(LNamespace));
end;

procedure TYaraCompiler.DefineInteger(const AName: string; const AValue: Int64);
var
  LName: UTF8String;
  LCode: Integer;
begin
  LName := ToUtf8(AName);
  LCode := yr_compiler_define_integer_variable(FHandle, PAnsiChar(LName), AValue);
  if LCode <> ERROR_SUCCESS then
    raise EYaraError.CreateCode(LCode);
end;

procedure TYaraCompiler.DefineBoolean(const AName: string; const AValue: Boolean);
var
  LName: UTF8String;
  LCode: Integer;
begin
  LName := ToUtf8(AName);
  LCode := yr_compiler_define_boolean_variable(FHandle, PAnsiChar(LName), Ord(AValue));
  if LCode <> ERROR_SUCCESS then
    raise EYaraError.CreateCode(LCode);
end;

procedure TYaraCompiler.DefineFloat(const AName: string; const AValue: Double);
var
  LName: UTF8String;
  LCode: Integer;
begin
  LName := ToUtf8(AName);
  LCode := yr_compiler_define_float_variable(FHandle, PAnsiChar(LName), AValue);
  if LCode <> ERROR_SUCCESS then
    raise EYaraError.CreateCode(LCode);
end;

procedure TYaraCompiler.DefineString(const AName, AValue: string);
var
  LName, LValue: UTF8String;
  LCode: Integer;
begin
  LName := ToUtf8(AName);
  LValue := ToUtf8(AValue);
  LCode := yr_compiler_define_string_variable(FHandle, PAnsiChar(LName), PAnsiChar(LValue));
  if LCode <> ERROR_SUCCESS then
    raise EYaraError.CreateCode(LCode);
end;

function TYaraCompiler.ErrorCount: Integer;
var
  LMessage: TYaraMessage;
begin
  Result := 0;
  for LMessage in FMessages do
    if LMessage.IsError then
      Inc(Result);
end;

function TYaraCompiler.Messages: TArray<TYaraMessage>;
begin
  Result := FMessages.ToArray;
end;

function TYaraCompiler.GetRules: TYaraRules;
var
  LHandle: PYrRules;
  LCode: Integer;
  LText: string;
  LMessage: TYaraMessage;
begin
  if ErrorCount > 0 then
  begin
    LText := '';
    for LMessage in FMessages do
      if LMessage.IsError then
      begin
        LText := LMessage.ToString;
        Break;
      end;
    raise EYaraError.CreateCode(11, 'The rules do not compile: ' + LText);
  end;
  LCode := yr_compiler_get_rules(FHandle, LHandle);
  if LCode <> ERROR_SUCCESS then
    raise EYaraError.CreateCode(LCode);
  Result := TYaraRules.CreateFromHandle(LHandle);
end;

end.
