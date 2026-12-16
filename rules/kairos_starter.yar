/*
 * Kairos Triage Lab — Starter Offline Heuristic YARA Rules
 *
 * Strictly defensive static triage indicators (no real malware payloads).
 * Add your own local .yar / .yara rules to this directory for offline scanning.
 */

rule Kairos_Suspicious_PowerShell_Execution
{
    meta:
        description = "Detects common obfuscated or encoded PowerShell execution flags"
        severity = "medium"
        category = "script_heuristic"
    strings:
        $ps1 = "powershell" nocase
        $enc1 = "-EncodedCommand" nocase
        $enc2 = "-enc " nocase
        $iex1 = "Invoke-Expression" nocase
        $iex2 = "FromBase64String" nocase
        $bypass = "-ExecutionPolicy Bypass" nocase
    condition:
        $ps1 and (any of ($enc1, $enc2, $iex1, $iex2, $bypass))
}

rule Kairos_Process_Injection_API_Cluster
{
    meta:
        description = "Detects classic Windows process injection API strings in a binary"
        severity = "high"
        category = "winapi_heuristic"
    strings:
        $api1 = "VirtualAllocEx" ascii wide
        $api2 = "WriteProcessMemory" ascii wide
        $api3 = "CreateRemoteThread" ascii wide
        $api4 = "NtUnmapViewOfSection" ascii wide
        $api5 = "QueueUserAPC" ascii wide
    condition:
        2 of ($api*)
}

rule Kairos_LOLBin_Download_Indicators
{
    meta:
        description = "Detects Living-off-the-Land downloader command strings"
        severity = "medium"
        category = "lolbin_heuristic"
    strings:
        $c1 = "certutil" nocase
        $c2 = "-urlcache" nocase
        $b1 = "bitsadmin" nocase
        $b2 = "/transfer" nocase
        $m1 = "mshta" nocase
        $u1 = "http://" nocase
        $u2 = "https://" nocase
    condition:
        ($c1 and $c2) or ($b1 and $b2) or ($m1 and any of ($u1, $u2))
}

rule Kairos_Linux_Shell_Download_Exec
{
    meta:
        description = "Detects common shell downloader-and-execute patterns"
        severity = "medium"
        category = "linux_script_heuristic"
    strings:
        $dl1 = "curl " ascii
        $dl2 = "wget " ascii
        $exec1 = "| sh" ascii
        $exec2 = "| bash" ascii
        $exec3 = "chmod +x" ascii
    condition:
        any of ($dl*) and any of ($exec*)
}
