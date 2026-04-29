rule Malware_Generic_EXE {
    meta:
        description = "Generic malware signature for suspicious executables"
        author = "USB Cleaner"
        severity = "medium"
    strings:
        $mz = { 4D 5A }  // MZ header
        $suspicious1 = "cmd.exe" nocase
        $suspicious2 = "powershell" nocase
        $suspicious3 = "regedit" nocase
        $suspicious4 = "net user" nocase
    condition:
        $mz at 0 and 2 of ($suspicious1, $suspicious2, $suspicious3, $suspicious4)
}

rule Trojan_Downloader {
    meta:
        description = "Trojan downloader pattern"
        author = "USB Cleaner"
        severity = "high"
    strings:
        $url1 = "http://" nocase
        $url2 = "https://" nocase
        $download = "DownloadFile" nocase
        $exec = "ShellExecute" nocase
    condition:
        $url1 and $download and $exec
}

rule Ransomware_Encryptor {
    meta:
        description = "Ransomware encryption pattern"
        author = "USB Cleaner"
        severity = "critical"
    strings:
        $encrypt1 = "encrypt" nocase
        $encrypt2 = "AES" nocase
        $ransom = "ransom" nocase
        $note = "README.txt" nocase
    condition:
        2 of ($encrypt1, $encrypt2, $ransom, $note)
}

rule Virus_Script {
    meta:
        description = "Malicious script pattern"
        author = "USB Cleaner"
        severity = "high"
    strings:
        $bat1 = "@echo off"
        $vbs1 = "WScript" nocase
        $ps1 = "powershell" nocase
        $susp = "delete" nocase
    condition:
        ($bat1 or $vbs1 or $ps1) and $susp
}

rule Backdoor_Generic {
    meta:
        description = "Generic backdoor pattern"
        author = "USB Cleaner"
        severity = "high"
    strings:
        $connect = "connect" nocase
        $shell = "shell" nocase
        $reverse = "reverse" nocase
        $port = "4444"  // Common backdoor port
    condition:
        $connect and $shell and ($reverse or $port)
}