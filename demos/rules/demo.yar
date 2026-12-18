// DelphiYara demo rules. MIT License.

import "pe"

rule demo_hello : demo text
{
    meta:
        description = "The words Hello and World (text or bytes)"
    strings:
        $hello = "Hello" nocase
        $world = { 57 6F 72 6C 64 }
    condition:
        $hello and $world
}

rule demo_windows_executable : demo pe
{
    meta:
        description = "MZ header with a valid PE signature"
    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550
}

rule demo_pe_64bit : demo pe
{
    meta:
        description = "PE file for x64 (uses the pe module)"
    condition:
        pe.machine == pe.MACHINE_AMD64
}
