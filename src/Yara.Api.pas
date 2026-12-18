// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
{
   DelphiYara  |  MIT License
   The low level: the functions of libyara.dll, loaded at run time (the program starts without the DLL; YaraLoadLibrary says whether it is there).
   The functions yrd_* are not part of YARA: they come from native\yrd_ext.c, which is compiled into the DLL that this project builds. They give the name,
   tags, meta values and string matches of a rule through callbacks, so that no structure of YARA is declared in Pascal.
}
unit Yara.Api;

{$IFDEF FPC}{$MODE DELPHIUNICODE}{$ENDIF}

interface

uses
  {$IFDEF FPC}Windows, SysUtils{$ELSE}Winapi.Windows, System.SysUtils{$ENDIF};

const
  // the answers of a scan callback
  CALLBACK_CONTINUE = 0;
  CALLBACK_ABORT = 1;
  CALLBACK_ERROR = 2;

  // the messages of a scan callback
  CALLBACK_MSG_RULE_MATCHING = 1;
  CALLBACK_MSG_RULE_NOT_MATCHING = 2;
  CALLBACK_MSG_SCAN_FINISHED = 3;
  CALLBACK_MSG_IMPORT_MODULE = 4;
  CALLBACK_MSG_MODULE_IMPORTED = 5;
  CALLBACK_MSG_TOO_MANY_MATCHES = 6;
  CALLBACK_MSG_CONSOLE_LOG = 7;
  CALLBACK_MSG_TOO_SLOW_SCANNING = 8;

  // the flags of a scan
  SCAN_FLAGS_FAST_MODE = 1;
  SCAN_FLAGS_PROCESS_MEMORY = 2;
  SCAN_FLAGS_NO_TRYCATCH = 4;
  SCAN_FLAGS_REPORT_RULES_MATCHING = 8;
  SCAN_FLAGS_REPORT_RULES_NOT_MATCHING = 16;

  // the levels of a message of the compiler
  COMPILER_LEVEL_ERROR = 0;
  COMPILER_LEVEL_WARNING = 1;

  // the types of a meta value (yrd_rule_metas)
  META_TYPE_INTEGER = 1;
  META_TYPE_STRING = 2;
  META_TYPE_BOOLEAN = 3;

  // the flags of a rule (yrd_rule_flags)
  RULE_FLAGS_PRIVATE = 1;
  RULE_FLAGS_GLOBAL = 2;

  ERROR_SUCCESS = 0;

type
  PYrCompiler = Pointer;
  PYrRules = Pointer;
  PYrRule = Pointer;
  PYrScanContext = Pointer;

  // int callback(YR_SCAN_CONTEXT* context, int message, void* message_data, void* user_data)
  TYrScanCallback = function(Context: PYrScanContext; Message: Integer; MessageData: Pointer; UserData: Pointer): Integer; cdecl;
  // void callback(int error_level, const char* file_name, int line_number, const YR_RULE* rule, const char* message, void* user_data)
  TYrCompilerCallback = procedure(ErrorLevel: Integer; FileName: PAnsiChar; LineNumber: Integer; Rule: PYrRule; Message: PAnsiChar; UserData: Pointer); cdecl;
  // size_t read(void* ptr, size_t size, size_t count, void* user_data), and write
  TYrStreamRead = function(Buffer: Pointer; Size, Count: NativeUInt; UserData: Pointer): NativeUInt; cdecl;
  TYrStreamWrite = function(Buffer: Pointer; Size, Count: NativeUInt; UserData: Pointer): NativeUInt; cdecl;
  // YR_STREAM
  TYrStream = record
    UserData: Pointer;
    Read: TYrStreamRead;
    Write: TYrStreamWrite;
  end;
  PYrStream = ^TYrStream;

  TYrdTextCallback = procedure(Text: PAnsiChar; UserData: Pointer); cdecl;
  TYrdMetaCallback = procedure(Name: PAnsiChar; MetaType: Integer; Number: Int64; Text: PAnsiChar; UserData: Pointer); cdecl;
  TYrdMatchCallback = procedure(StringIdentifier: PAnsiChar; Offset: Int64; MatchLength: Integer; Data: PByte; DataLength: Integer; XorKey: Integer; UserData: Pointer); cdecl;

var
  yr_initialize: function: Integer; cdecl;
  yr_finalize: function: Integer; cdecl;

  yr_compiler_create: function(out Compiler: PYrCompiler): Integer; cdecl;
  yr_compiler_destroy: procedure(Compiler: PYrCompiler); cdecl;
  yr_compiler_set_callback: procedure(Compiler: PYrCompiler; Callback: TYrCompilerCallback; UserData: Pointer); cdecl;
  yr_compiler_add_bytes: function(Compiler: PYrCompiler; Data: Pointer; Size: NativeUInt; Namespace: PAnsiChar): Integer; cdecl;
  yr_compiler_add_string: function(Compiler: PYrCompiler; Rules: PAnsiChar; Namespace: PAnsiChar): Integer; cdecl;
  yr_compiler_get_rules: function(Compiler: PYrCompiler; out Rules: PYrRules): Integer; cdecl;
  yr_compiler_define_integer_variable: function(Compiler: PYrCompiler; Identifier: PAnsiChar; Value: Int64): Integer; cdecl;
  yr_compiler_define_boolean_variable: function(Compiler: PYrCompiler; Identifier: PAnsiChar; Value: Integer): Integer; cdecl;
  yr_compiler_define_float_variable: function(Compiler: PYrCompiler; Identifier: PAnsiChar; Value: Double): Integer; cdecl;
  yr_compiler_define_string_variable: function(Compiler: PYrCompiler; Identifier: PAnsiChar; Value: PAnsiChar): Integer; cdecl;

  yr_rules_destroy: function(Rules: PYrRules): Integer; cdecl;
  yr_rules_scan_mem: function(Rules: PYrRules; Buffer: Pointer; Size: NativeUInt; Flags: Integer; Callback: TYrScanCallback; UserData: Pointer; Timeout: Integer): Integer; cdecl;
  yr_rules_save_stream: function(Rules: PYrRules; Stream: PYrStream): Integer; cdecl;
  yr_rules_load_stream: function(Stream: PYrStream; out Rules: PYrRules): Integer; cdecl;
  yr_rules_define_integer_variable: function(Rules: PYrRules; Identifier: PAnsiChar; Value: Int64): Integer; cdecl;
  yr_rules_define_boolean_variable: function(Rules: PYrRules; Identifier: PAnsiChar; Value: Integer): Integer; cdecl;
  yr_rules_define_float_variable: function(Rules: PYrRules; Identifier: PAnsiChar; Value: Double): Integer; cdecl;
  yr_rules_define_string_variable: function(Rules: PYrRules; Identifier: PAnsiChar; Value: PAnsiChar): Integer; cdecl;

  // the helpers of DelphiYara (native\yrd_ext.c)
  yrd_interface_version: function: Integer; cdecl;
  yrd_yara_version: function: PAnsiChar; cdecl;
  yrd_rule_identifier: function(Rule: PYrRule): PAnsiChar; cdecl;
  yrd_rule_namespace: function(Rule: PYrRule): PAnsiChar; cdecl;
  yrd_rule_flags: function(Rule: PYrRule): Integer; cdecl;
  yrd_rule_tags: procedure(Rule: PYrRule; Callback: TYrdTextCallback; UserData: Pointer); cdecl;
  yrd_rule_metas: procedure(Rule: PYrRule; Callback: TYrdMetaCallback; UserData: Pointer); cdecl;
  yrd_rule_matches: procedure(Context: PYrScanContext; Rule: PYrRule; Callback: TYrdMatchCallback; UserData: Pointer); cdecl;
  yrd_rule_string_count: function(Rule: PYrRule): Integer; cdecl;

// Loads the DLL and starts the library (yr_initialize). APath may be empty: then libyara.dll next to the program is tried, then the environment variable
// DELPHIYARA_DLL, then the usual search of Windows. Returns False when the DLL or one of its functions is not there; YaraLastError says what.
function YaraLoadLibrary(const APath: string = ''): Boolean;
function YaraLibraryLoaded: Boolean;
// Stops the library (yr_finalize) and unloads the DLL.
procedure YaraUnloadLibrary;
function YaraLibraryPath: string;
function YaraLastError: string;
// The text for an error code of YARA (the numbers of error.h)
function YaraErrorText(const ACode: Integer): string;

implementation

var
  GModule: HMODULE;
  GPath: string;
  GLastError: string;

function YaraErrorText(const ACode: Integer): string;
begin
  case ACode of
    0: Result := 'success';
    1: Result := 'not enough memory';
    2: Result := 'could not attach to the process';
    3: Result := 'could not open the file';
    4: Result := 'could not map the file';
    6: Result := 'invalid file';
    7: Result := 'corrupt file';
    8: Result := 'unsupported file version';
    9: Result := 'invalid regular expression';
    10: Result := 'invalid hex string';
    11: Result := 'syntax error';
    14: Result := 'duplicated identifier';
    17: Result := 'duplicated string identifier';
    18: Result := 'unreferenced string';
    19: Result := 'undefined string';
    20: Result := 'undefined identifier';
    24: Result := 'wrong type';
    25: Result := 'the execution stack overflowed';
    26: Result := 'the scan took too long (timeout)';
    27: Result := 'too many scan threads';
    28: Result := 'a callback failed';
    29: Result := 'invalid argument';
    30: Result := 'too many matches';
    31: Result := 'internal fatal error';
    34: Result := 'unknown module';
    45: Result := 'regular expression too large';
    47: Result := 'could not read the memory of the process';
    53: Result := 'a callback is required';
    55: Result := 'could not read the file';
    58: Result := 'could not write the file';
    65: Result := 'scanning is too slow';
  else
    Result := 'YARA error ' + IntToStr(ACode);
  end;
end;

function Bind(const AName: string; const AVariable: PPointer): Boolean;
var
  LName: AnsiString;
begin
  LName := AnsiString(AName);
  AVariable^ := GetProcAddress(GModule, PAnsiChar(LName));
  Result := AVariable^ <> nil;
  if not Result then
    GLastError := 'libyara.dll has no function ' + AName + ' (the DLL is not the one that DelphiYara builds)';
end;

function YaraLibraryLoaded: Boolean;
begin
  Result := GModule <> 0;
end;

function YaraLibraryPath: string;
begin
  Result := GPath;
end;

function YaraLastError: string;
begin
  Result := GLastError;
end;

function BindAll: Boolean;
begin
  Result :=
    Bind('yr_initialize', @@yr_initialize) and Bind('yr_finalize', @@yr_finalize) and
    Bind('yr_compiler_create', @@yr_compiler_create) and Bind('yr_compiler_destroy', @@yr_compiler_destroy) and
    Bind('yr_compiler_set_callback', @@yr_compiler_set_callback) and Bind('yr_compiler_add_bytes', @@yr_compiler_add_bytes) and
    Bind('yr_compiler_add_string', @@yr_compiler_add_string) and Bind('yr_compiler_get_rules', @@yr_compiler_get_rules) and
    Bind('yr_compiler_define_integer_variable', @@yr_compiler_define_integer_variable) and
    Bind('yr_compiler_define_boolean_variable', @@yr_compiler_define_boolean_variable) and
    Bind('yr_compiler_define_float_variable', @@yr_compiler_define_float_variable) and
    Bind('yr_compiler_define_string_variable', @@yr_compiler_define_string_variable) and
    Bind('yr_rules_destroy', @@yr_rules_destroy) and Bind('yr_rules_scan_mem', @@yr_rules_scan_mem) and
    Bind('yr_rules_save_stream', @@yr_rules_save_stream) and Bind('yr_rules_load_stream', @@yr_rules_load_stream) and
    Bind('yr_rules_define_integer_variable', @@yr_rules_define_integer_variable) and
    Bind('yr_rules_define_boolean_variable', @@yr_rules_define_boolean_variable) and
    Bind('yr_rules_define_float_variable', @@yr_rules_define_float_variable) and
    Bind('yr_rules_define_string_variable', @@yr_rules_define_string_variable) and
    Bind('yrd_interface_version', @@yrd_interface_version) and Bind('yrd_yara_version', @@yrd_yara_version) and
    Bind('yrd_rule_identifier', @@yrd_rule_identifier) and Bind('yrd_rule_namespace', @@yrd_rule_namespace) and
    Bind('yrd_rule_flags', @@yrd_rule_flags) and Bind('yrd_rule_tags', @@yrd_rule_tags) and Bind('yrd_rule_metas', @@yrd_rule_metas) and
    Bind('yrd_rule_matches', @@yrd_rule_matches) and Bind('yrd_rule_string_count', @@yrd_rule_string_count);
end;

function YaraLoadLibrary(const APath: string): Boolean;
var
  LPath, LEnv: string;
  LResult: Integer;
begin
  if GModule <> 0 then
    Exit(True);
  GLastError := '';
  LPath := APath;
  if LPath = '' then
    LPath := ExtractFilePath(ParamStr(0)) + 'libyara.dll';
  if (APath = '') and not FileExists(LPath) then
  begin
    LEnv := GetEnvironmentVariable('DELPHIYARA_DLL');
    if LEnv <> '' then
      LPath := LEnv
    else
      LPath := 'libyara.dll';
  end;
  GModule := LoadLibraryW(PWideChar(LPath));
  if GModule = 0 then
  begin
    GLastError := 'libyara.dll could not be loaded (' + LPath + '): ' + SysErrorMessage(GetLastError);
    Exit(False);
  end;
  GPath := LPath;
  if not BindAll then
  begin
    FreeLibrary(GModule);
    GModule := 0;
    Exit(False);
  end;
  if yrd_interface_version() < 1 then
  begin
    GLastError := 'the interface of the DLL is too old';
    FreeLibrary(GModule);
    GModule := 0;
    Exit(False);
  end;
  LResult := yr_initialize();
  if LResult <> ERROR_SUCCESS then
  begin
    GLastError := 'yr_initialize failed: ' + YaraErrorText(LResult);
    FreeLibrary(GModule);
    GModule := 0;
    Exit(False);
  end;
  Result := True;
end;

procedure YaraUnloadLibrary;
begin
  if GModule = 0 then
    Exit;
  yr_finalize();
  FreeLibrary(GModule);
  GModule := 0;
end;

initialization

finalization
  YaraUnloadLibrary;

end.
