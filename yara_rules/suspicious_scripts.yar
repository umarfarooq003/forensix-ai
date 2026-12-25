/*
    ForensiX AI - suspicious script content
    Covers PowerShell, batch, shell and other script payload patterns.
*/

rule PowerShell_Encoded_Command
{
    meta:
        description = "PowerShell invoked with an encoded (Base64) command"
        author = "ForensiX AI"
        severity = "high"
        confidence = "high"
        reference = "MITRE T1027 - Obfuscated Files or Information"
    strings:
        $e1 = "-EncodedCommand" ascii nocase wide
        $e2 = "-enc " ascii nocase wide
        $e3 = "FromBase64String" ascii nocase wide
    condition:
        any of them
}

rule PowerShell_Download_Cradle
{
    meta:
        description = "PowerShell download-and-execute pattern"
        author = "ForensiX AI"
        severity = "high"
        confidence = "high"
        reference = "MITRE T1105 - Ingress Tool Transfer"
    strings:
        $d1 = "DownloadString" ascii nocase wide
        $d2 = "DownloadFile" ascii nocase wide
        $d3 = "Net.WebClient" ascii nocase wide
        $d4 = "Invoke-WebRequest" ascii nocase wide
        $d5 = "Start-BitsTransfer" ascii nocase wide
        $x1 = "Invoke-Expression" ascii nocase wide
        $x2 = "IEX" ascii wide
    condition:
        any of ($d*) and any of ($x*)
}

rule PowerShell_Execution_Policy_Bypass
{
    meta:
        description = "PowerShell launched with hidden window and policy bypass"
        author = "ForensiX AI"
        severity = "medium"
        confidence = "high"
        reference = "MITRE T1059.001 - PowerShell"
    strings:
        $b1 = "-ExecutionPolicy Bypass" ascii nocase wide
        $b2 = "-ep bypass" ascii nocase wide
        $b3 = "-WindowStyle Hidden" ascii nocase wide
        $b4 = "-w hidden" ascii nocase wide
        $b5 = "-NoProfile" ascii nocase wide
        $b6 = "-nop" ascii nocase wide
    condition:
        2 of them
}

rule PowerShell_Defender_Tampering
{
    meta:
        description = "Script modifies Microsoft Defender settings or exclusions"
        author = "ForensiX AI"
        severity = "high"
        confidence = "high"
        reference = "MITRE T1562.001 - Impair Defenses"
    strings:
        $s1 = "Add-MpPreference" ascii nocase wide
        $s2 = "Set-MpPreference" ascii nocase wide
        $s3 = "ExclusionPath" ascii nocase wide
        $s4 = "DisableRealtimeMonitoring" ascii nocase wide
    condition:
        any of them
}

rule Windows_Shadow_Copy_Deletion
{
    meta:
        description = "Script deletes volume shadow copies or backups"
        author = "ForensiX AI"
        severity = "critical"
        confidence = "high"
        reference = "MITRE T1490 - Inhibit System Recovery"
    strings:
        $s1 = "vssadmin delete shadows" ascii nocase wide
        $s2 = "wbadmin delete catalog" ascii nocase wide
        $s3 = "bcdedit /set {default} recoveryenabled no" ascii nocase wide
        $s4 = "Win32_ShadowCopy" ascii nocase wide
    condition:
        any of them
}

rule Shell_Reverse_Shell_OneLiner
{
    meta:
        description = "Shell script contains a reverse-shell one-liner"
        author = "ForensiX AI"
        severity = "critical"
        confidence = "high"
        reference = "MITRE T1059.004 - Unix Shell"
    strings:
        $r1 = "/dev/tcp/" ascii
        $r2 = "nc -e" ascii
        $r3 = "ncat -e" ascii
        $r4 = "bash -i >&" ascii
        $r5 = "socket.SOCK_STREAM" ascii
        $r6 = "pty.spawn" ascii
    condition:
        any of them
}

rule Shell_Download_Pipe_Execute
{
    meta:
        description = "Script downloads content and pipes it straight into a shell"
        author = "ForensiX AI"
        severity = "high"
        confidence = "high"
        reference = "MITRE T1105 - Ingress Tool Transfer"
    strings:
        $c1 = "curl" ascii nocase
        $c2 = "wget" ascii nocase
        $p1 = "| bash" ascii
        $p2 = "|bash" ascii
        $p3 = "| sh" ascii
        $p4 = "|sh" ascii
    condition:
        any of ($c*) and any of ($p*)
}

rule Shell_History_Tampering
{
    meta:
        description = "Script clears shell history or disables logging"
        author = "ForensiX AI"
        severity = "high"
        confidence = "high"
        reference = "MITRE T1070.003 - Clear Command History"
    strings:
        $h1 = "history -c" ascii
        $h2 = "HISTFILE=/dev/null" ascii
        $h3 = "unset HISTFILE" ascii
        $h4 = "rm -f ~/.bash_history" ascii
        $h5 = "shred" ascii
    condition:
        any of them
}

rule Script_Credential_File_Access
{
    meta:
        description = "Script reads sensitive credential files"
        author = "ForensiX AI"
        severity = "high"
        confidence = "medium"
        reference = "MITRE T1003.008 - /etc/passwd and /etc/shadow"
    strings:
        $f1 = "/etc/shadow" ascii
        $f2 = "/root/.ssh/id_rsa" ascii
        $f3 = ".aws/credentials" ascii
        $f4 = "authorized_keys" ascii
    condition:
        any of them
}
