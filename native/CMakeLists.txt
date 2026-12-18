cmake_minimum_required(VERSION 3.15)
# libyara.dll: the official source of VirusTotal/yara (set YARA_SOURCE_DIR to its folder; build.ps1 fetches the tag) plus the helpers of DelphiYara (yrd_ext.c).
# The project of YARA has no CMake file, so this file was written for DelphiYara. With YARA_OPENSSL_DIR (the install folder of a static OpenSSL, see build-openssl.bat) the DLL is built with
# OpenSSL (HAVE_LIBCRYPTO): the signature parts of the pe module (pe.signatures, pe.number_of_signatures, pe.is_signed ...) and the hash module work. Without it the Windows
# crypto API (HAVE_WINCRYPT_H) does the hashes and the signature parts are missing. Never built: the cuckoo module (Jansson) and the magic module (libmagic).
project(libyara C)

if(NOT YARA_SOURCE_DIR)
  message(FATAL_ERROR "Set YARA_SOURCE_DIR to the folder of the YARA source")
endif()

set(CMAKE_POLICY_DEFAULT_CMP0091 NEW)
# the static runtime: the DLL needs no redistributable
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded")

set(Y "${YARA_SOURCE_DIR}/libyara")

set(SRC
  ${Y}/ahocorasick.c ${Y}/arena.c ${Y}/atoms.c ${Y}/base64.c ${Y}/bitmask.c ${Y}/compiler.c ${Y}/exec.c ${Y}/exefiles.c ${Y}/filemap.c
  ${Y}/grammar.c ${Y}/hash.c ${Y}/hex_grammar.c ${Y}/hex_lexer.c ${Y}/lexer.c ${Y}/libyara.c ${Y}/mem.c ${Y}/modules.c ${Y}/notebook.c ${Y}/object.c
  ${Y}/parser.c ${Y}/proc.c ${Y}/proc/windows.c ${Y}/re.c ${Y}/re_grammar.c ${Y}/re_lexer.c ${Y}/rules.c ${Y}/scan.c ${Y}/scanner.c ${Y}/sizedstr.c
  ${Y}/stack.c ${Y}/stopwatch.c ${Y}/stream.c ${Y}/strutils.c ${Y}/threading.c ${Y}/endian.c ${Y}/simple_str.c
  ${Y}/modules/console/console.c ${Y}/modules/dex/dex.c ${Y}/modules/dotnet/dotnet.c ${Y}/modules/elf/elf.c ${Y}/modules/hash/hash.c
  ${Y}/modules/macho/macho.c ${Y}/modules/math/math.c ${Y}/modules/pe/pe.c ${Y}/modules/pe/pe_utils.c ${Y}/modules/string/string.c
  ${Y}/modules/tests/tests.c ${Y}/modules/time/time.c
  ${Y}/tlshc/tlsh.c ${Y}/tlshc/tlsh_impl.c ${Y}/tlshc/tlsh_util.c
  ${CMAKE_CURRENT_LIST_DIR}/yrd_ext.c
)
if(YARA_OPENSSL_DIR)
  list(APPEND SRC ${Y}/modules/pe/authenticode-parser/authenticode.c ${Y}/modules/pe/authenticode-parser/certificate.c ${Y}/modules/pe/authenticode-parser/helper.c
    ${Y}/modules/pe/authenticode-parser/countersignature.c ${Y}/modules/pe/authenticode-parser/structs.c)
endif()

add_library(libyara SHARED ${SRC})
target_include_directories(libyara PRIVATE ${Y} ${Y}/include ${YARA_SOURCE_DIR})
if(YARA_OPENSSL_DIR)
  target_include_directories(libyara PRIVATE ${Y}/modules/pe ${YARA_OPENSSL_DIR}/include)
  target_compile_definitions(libyara PRIVATE HAVE_LIBCRYPTO)
  target_link_libraries(libyara PRIVATE ${YARA_OPENSSL_DIR}/lib/libcrypto.lib user32 gdi32)
else()
  target_compile_definitions(libyara PRIVATE HAVE_WINCRYPT_H)
endif()
target_compile_definitions(libyara PRIVATE
  _CRT_SECURE_NO_WARNINGS YR_BUILDING_DLL USE_WINDOWS_PROC
  DOTNET_MODULE HASH_MODULE MACHO_MODULE DEX_MODULE BUCKETS_128 CHECKSUM_1B NDEBUG=1)
target_link_libraries(libyara PRIVATE advapi32 crypt32 ws2_32 psapi)
set_target_properties(libyara PROPERTIES PREFIX "" OUTPUT_NAME "libyara")
