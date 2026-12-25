/*
    ForensiX AI - suspicious Windows PE indicators
    These rules highlight characteristics worth reviewing. A match is an
    indicator for an analyst, not a malware verdict.
*/

rule PE_File_Detected
{
    meta:
        description = "File has a Windows PE (MZ) header"
        author = "ForensiX AI"
        severity = "informational"
        confidence = "high"
        reference = "Executable content in evidence should be reviewed for origin"
    strings:
        $mz = { 4D 5A }
        $pe = "PE\x00\x00"
    condition:
        $mz at 0 and $pe in (0..1024)
}

rule PE_Suspicious_Import_Process_Injection
{
    meta:
        description = "PE imports APIs commonly used for process injection"
        author = "ForensiX AI"
        severity = "high"
        confidence = "medium"
        reference = "MITRE T1055 - Process Injection"
    strings:
        $mz = { 4D 5A }
        $a1 = "VirtualAllocEx" ascii nocase
        $a2 = "WriteProcessMemory" ascii nocase
        $a3 = "CreateRemoteThread" ascii nocase
        $a4 = "NtUnmapViewOfSection" ascii nocase
        $a5 = "QueueUserAPC" ascii nocase
        $a6 = "SetWindowsHookEx" ascii nocase
    condition:
        $mz at 0 and 2 of ($a*)
}

rule PE_Credential_Dumping_Strings
{
    meta:
        description = "Binary references credential-dumping tooling or LSASS access"
        author = "ForensiX AI"
        severity = "critical"
        confidence = "medium"
        reference = "MITRE T1003 - OS Credential Dumping"
    strings:
        $s1 = "mimikatz" ascii nocase wide
        $s2 = "sekurlsa" ascii nocase wide
        $s3 = "lsadump" ascii nocase wide
        $s4 = "MiniDumpWriteDump" ascii
        $s5 = "lsass.exe" ascii nocase wide
        $s6 = "wdigest" ascii nocase wide
    condition:
        2 of ($s*)
}

rule PE_Anti_Analysis_Indicators
{
    meta:
        description = "PE contains anti-debugging or anti-VM strings"
        author = "ForensiX AI"
        severity = "medium"
        confidence = "low"
        reference = "MITRE T1497 - Virtualization/Sandbox Evasion"
    strings:
        $mz = { 4D 5A }
        $a1 = "IsDebuggerPresent" ascii
        $a2 = "CheckRemoteDebuggerPresent" ascii
        $a3 = "NtQueryInformationProcess" ascii
        $v1 = "VMwareService" ascii nocase
        $v2 = "VBoxGuest" ascii nocase
        $v3 = "vmtoolsd" ascii nocase
        $v4 = "SbieDll" ascii nocase
    condition:
        $mz at 0 and (2 of ($a*) or any of ($v*))
}

rule PE_Packed_Or_Obfuscated
{
    meta:
        description = "PE shows packer section names"
        author = "ForensiX AI"
        severity = "medium"
        confidence = "medium"
        reference = "MITRE T1027.002 - Software Packing"
    strings:
        $mz = { 4D 5A }
        $p1 = "UPX0" ascii
        $p2 = "UPX1" ascii
        $p3 = ".aspack" ascii
        $p4 = ".themida" ascii
        $p5 = "MPRESS1" ascii
        $p6 = ".enigma" ascii
    condition:
        $mz at 0 and any of ($p*)
}

rule ELF_File_Detected
{
    meta:
        description = "File has an ELF header (Linux/Unix executable)"
        author = "ForensiX AI"
        severity = "informational"
        confidence = "high"
    strings:
        $elf = { 7F 45 4C 46 }
    condition:
        $elf at 0
}

rule ELF_Reverse_Shell_Indicators
{
    meta:
        description = "ELF binary references reverse-shell style networking calls"
        author = "ForensiX AI"
        severity = "high"
        confidence = "low"
        reference = "MITRE T1059.004 - Unix Shell"
    strings:
        $elf = { 7F 45 4C 46 }
        $s1 = "/bin/sh" ascii
        $s2 = "socket" ascii
        $s3 = "connect" ascii
        $s4 = "dup2" ascii
    condition:
        $elf at 0 and all of ($s*)
}
