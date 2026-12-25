/*
    ForensiX AI - behavioural and generic indicators
    Patterns that apply across file types: persistence, staging, C2 strings.
*/

rule Persistence_Registry_Run_Key
{
    meta:
        description = "Content references a Windows autorun registry key"
        author = "ForensiX AI"
        severity = "medium"
        confidence = "high"
        reference = "MITRE T1547.001 - Registry Run Keys"
    strings:
        $r1 = "CurrentVersion\\Run" ascii nocase wide
        $r2 = "CurrentVersion\\RunOnce" ascii nocase wide
        $r3 = "Winlogon\\Shell" ascii nocase wide
        $r4 = "Image File Execution Options" ascii nocase wide
    condition:
        any of them
}

rule Persistence_Scheduled_Task_Creation
{
    meta:
        description = "Content creates a scheduled task or cron entry"
        author = "ForensiX AI"
        severity = "medium"
        confidence = "high"
        reference = "MITRE T1053 - Scheduled Task/Job"
    strings:
        $t1 = "schtasks /create" ascii nocase wide
        $t2 = "Register-ScheduledTask" ascii nocase wide
        $t3 = "crontab -" ascii
        $t4 = "/etc/cron.d/" ascii
        $t5 = "systemctl enable" ascii
    condition:
        any of them
}

rule Persistence_Account_Manipulation
{
    meta:
        description = "Content creates accounts or changes privileged group membership"
        author = "ForensiX AI"
        severity = "high"
        confidence = "high"
        reference = "MITRE T1136 - Create Account"
    strings:
        $a1 = "net user" ascii nocase wide
        $a2 = "net localgroup administrators" ascii nocase wide
        $a3 = "useradd" ascii
        $a4 = "usermod -aG sudo" ascii
        $a5 = "New-LocalUser" ascii nocase wide
    condition:
        any of them
}

rule Discovery_Host_Enumeration
{
    meta:
        description = "Content performs host or domain enumeration"
        author = "ForensiX AI"
        severity = "low"
        confidence = "medium"
        reference = "MITRE T1082 - System Information Discovery"
    strings:
        $d1 = "whoami /all" ascii nocase wide
        $d2 = "net group \"domain admins\"" ascii nocase wide
        $d3 = "systeminfo" ascii nocase wide
        $d4 = "ipconfig /all" ascii nocase wide
        $d5 = "Get-ADUser" ascii nocase wide
        $d6 = "nltest /domain_trusts" ascii nocase wide
    condition:
        2 of them
}

rule Suspicious_Temp_Execution_Path
{
    meta:
        description = "Content references execution from a world-writable directory"
        author = "ForensiX AI"
        severity = "medium"
        confidence = "medium"
        reference = "MITRE T1036 - Masquerading"
    strings:
        $p1 = "C:\\Users\\Public\\" ascii nocase wide
        $p2 = "\\AppData\\Local\\Temp\\" ascii nocase wide
        $p3 = "/dev/shm/" ascii
        $p4 = "/var/tmp/." ascii
        $p5 = "/tmp/." ascii
    condition:
        any of them
}

rule C2_Common_Beacon_Strings
{
    meta:
        description = "Content contains strings seen in common C2 frameworks"
        author = "ForensiX AI"
        severity = "high"
        confidence = "low"
        reference = "MITRE T1071 - Application Layer Protocol"
    strings:
        $c1 = "beacon.dll" ascii nocase
        $c2 = "/submit.php?id=" ascii nocase
        $c3 = "meterpreter" ascii nocase
        $c4 = "ReflectiveLoader" ascii
        $c5 = "powershell -nop -w hidden -c" ascii nocase wide
    condition:
        any of them
}

rule Exfiltration_Archive_Staging
{
    meta:
        description = "Content stages data into an archive for exfiltration"
        author = "ForensiX AI"
        severity = "medium"
        confidence = "low"
        reference = "MITRE T1560 - Archive Collected Data"
    strings:
        $a1 = "Compress-Archive" ascii nocase wide
        $a2 = "7z.exe a -p" ascii nocase
        $a3 = "rar.exe a -hp" ascii nocase
        $a4 = "tar -czf /tmp/" ascii
    condition:
        any of them
}
