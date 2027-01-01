# Pester tests for the pseudonymised LLM report. All data is invented (example.com, documentation address ranges).
# The collector only runs elevated on Windows, so the tests load its functions without running the script body.
BeforeAll {
    $script:SourcePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'Collect-WifiLogs.ps1'
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($script:SourcePath, [ref]$null, [ref]$null)
    foreach ($fn in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)) {
        . ([scriptblock]::Create($fn.Extent.Text))
    }

    # Windows-only commands used by the functions under test
    function Get-CimInstance { $script:ComputerSystem }
    function Get-WifiAdapters { @() }

    $script:SavedEnv = @{}
    foreach ($n in 'COMPUTERNAME', 'USERNAME', 'USERDOMAIN', 'USERDNSDOMAIN') { $script:SavedEnv[$n] = [Environment]::GetEnvironmentVariable($n) }

    function Initialize-Run {
        $script:Case++
        $OutputPath = Join-Path $TestDrive "run$($script:Case)"
        $script:OutDir = $OutputPath
        $script:RunName = 'PC01_20260102_030405'
        $script:RunDir = Join-Path $OutputPath $script:RunName
        $script:Dir = @{}
        foreach ($n in 'Summary', 'Traces', 'Wireless', 'Network', 'System', 'Monitor', 'Llm') {
            $script:Dir[$n] = Join-Path $script:RunDir $n
            New-Item -ItemType Directory -Path $script:Dir[$n] -Force | Out-Null
        }
        $script:LogFile = Join-Path $script:RunDir 'collector.log'
        $script:LlmReportPath = Join-Path $script:Dir.Llm 'llm_report.md'
        $script:EventIdentifiers = $null
        $script:ComputerSystem = [pscustomobject]@{ PartOfDomain = $true; Domain = 'corp.example.com'; UserName = $null }
        $env:COMPUTERNAME = 'PC01'
        $env:USERNAME = 'adm-support'
        $env:USERDOMAIN = 'CORP'
        $env:USERDNSDOMAIN = 'CORP.EXAMPLE.COM'
    }

    # Redacts a report with the given text and returns the result.
    function Get-Redacted {
        param([string]$Text)
        $OutputPath = $script:OutDir
        $Text | Out-File -FilePath $script:LlmReportPath -Encoding utf8
        New-RedactedReport
        return (Get-Content -LiteralPath $script:RedactedPath -Raw -Encoding UTF8).TrimEnd()
    }

    $script:ae = [string][char]0xE4
    # Event text as in the report: one line, whitespace collapsed
    $script:Event12013 = '2026-01-02 03:04:05 | WLAN-AutoConfig/Operational | 12013 | Error | Wireless 802.1x authentication failed. Network Adapter: Intel(R) Wi-Fi 6 AX201 160MHz Interface GUID: {01234567-89ab-cdef-0123-456789abcdef} Local MAC Address: 02:00:5E:10:20:30 Network SSID: Muster Office BSS Type: Infrastructure Peer MAC Address: 02:00:5E:10:20:31 Identity: {0} User: {1} Domain: {2} Reason: Explicit Eap failure received Error: 0x40420110 EAP Reason: 0x40420110'
    $script:Event12013De = '2026-01-02 03:04:05 | WLAN-AutoConfig/Operational | 12013 | Fehler | Fehler bei der 802.1X-Drahtlosauthentifizierung. Netzwerkadapter: Intel(R) Wi-Fi 6 AX201 160MHz Schnittstellen-GUID: {01234567-89ab-cdef-0123-456789abcdef} Lokale MAC-Adresse: 02:00:5E:10:20:30 Netzwerk-SSID: Muster Office BSS-Typ: Infrastruktur Peer-MAC-Adresse: 02:00:5E:10:20:31 Identit' + $ae + 't: {0} Benutzer: {1} Dom' + $ae + 'ne: {2} Ursache: Explizites EAP-Fehlerpaket empfangen Fehler: 0x40420110'
    function Format-Event { param([string]$Template, [string[]]$Values) for ($i = 0; $i -lt 3; $i++) { $Template = $Template.Replace("{$i}", $Values[$i]) }; $Template }
}

AfterAll {
    foreach ($n in $script:SavedEnv.Keys) { [Environment]::SetEnvironmentVariable($n, $script:SavedEnv[$n]) }
}

Describe 'New-RedactedReport' {
    BeforeEach { Initialize-Run }

    Context 'users and names' {
        It 'replaces a user who is not the one running the script' {
            $r = Get-Redacted 'DCOM error for the user CORP\anna.muster, then anna.muster again'
            $r | Should -Not -Match 'anna|muster|CORP'
            [regex]::Matches($r, 'USER-\d+').Value | Select-Object -Unique | Should -HaveCount 1
        }
        It 'replaces a user of an unknown domain' {
            Get-Redacted 'user OTHER\anna.muster SID' | Should -Not -Match 'anna|OTHER'
        }
        It 'replaces <Value>' -ForEach @(
            @{ Value = 'anna.muster@example.com' }, @{ Value = 'anna.muster@corp.example.com' }, @{ Value = 'anna.muster@corp' }
        ) {
            Get-Redacted "Identity $Value failed" | Should -Match '^Identity EMAIL-1 failed$'
        }
        It 'replaces identity, user, domain and SSID in an event (<Lang>)' -ForEach @(@{ Lang = 'en' }, @{ Lang = 'de' }) {
            $template = if ($Lang -eq 'en') { $script:Event12013 } else { $script:Event12013De }
            $r = Get-Redacted (Format-Event $template 'amuster', 'amuster', 'OTHER')
            $r | Should -Not -Match 'amuster|OTHER|Muster|Office|02:00:5e'
            $r | Should -Match '0x40420110'
            $r | Should -Match '(Explicit Eap failure received|Explizites EAP-Fehlerpaket empfangen)'
            $r | Should -Match '^2026-01-02 03:04:05 \| WLAN-AutoConfig/Operational \| 12013 \|'
        }
        It 'replaces a name with spaces in the identity' {
            $r = Get-Redacted (Format-Event $script:Event12013 'Anna Muster', 'Anna Muster', 'NULL')
            $r | Should -Not -Match 'Anna|Muster'
        }
        It 'replaces a machine identity and machine accounts' {
            $r = Get-Redacted ((Format-Event $script:Event12013 'host/NB77.other.example.org', '', '') + "`nerror from the server dc77$. Target")
            $r | Should -Not -Match 'NB77|example|dc77'
        }
        It 'replaces user names in profile paths' {
            $r = Get-Redacted "C:\Users\amuster\AppData`nC:\Users\Anna Muster\AppData`nLocal Profile: C:\Users\bmuster`nC:\Users\Public"
            $r | Should -Not -Match 'muster|Anna'
            $r | Should -Match 'C:\\Users\\Public'
        }
        It 'replaces SIDs' {
            Get-Redacted 'SID (S-1-5-21-1111111111-222222222-333333333-1001) and S-1-5-18' | Should -Be 'SID (SID-1) and S-1-5-18'
        }
        It 'knows the logged-on user from Windows' {
            $script:ComputerSystem.UserName = 'CORP\amuster'
            Get-Redacted 'session of amuster ended' | Should -Be 'session of USER-2 ended'
        }
        It 'keeps built-in accounts readable' {
            $text = 'NT AUTHORITY\SYSTEM and BUILTIN\Users and VORDEFINIERT\Benutzer'
            Get-Redacted $text | Should -Be $text
        }
    }

    Context 'addresses' {
        It 'replaces IPv4 <_> without any network dump' -ForEach '10.1.2.3', '192.0.2.10', '198.51.100.7', '192.168.1.1', '172.16.5.4' {
            Get-Redacted "RADIUS server $_, port 1812; ${_}:1812; $_." | Should -Be 'RADIUS server IP-1, port 1812; IP-1:1812; IP-1.'
        }
        It 'keeps masks, unspecified, loopback and APIPA addresses' {
            $text = '255.255.255.0 0.0.0.0 127.0.0.1 169.254.10.20'
            Get-Redacted $text | Should -Be $text
        }
        It 'replaces IPv6 <_>' -ForEach 'fe80::5eff:fe10:2030', '2001:db8::1', '2001:db8:0:1:2:3:4:5', '2001:db8::192.0.2.1', 'ff02::1:ff10:2030' {
            Get-Redacted "addr $_ and $_%12, ${_}: timeout" | Should -Be 'addr IP6-1 and IP6-1%12, IP6-1: timeout'
        }
        It 'replaces IPv6 directly after a colon and maps all spellings to one token' {
            Get-Redacted 'Address:2001:DB8::1 2001:0db8:0:0:0:0:0:1' | Should -Be 'Address:IP6-1 IP6-1'
        }
        It 'replaces all MAC notations with the same token' {
            Get-Redacted '02:00:5e:aa:bb:cc 02-00-5E-AA-BB-CC 0200.5eaa.bbcc 02005eaabbcc 0x02005EAABBCC' | Should -Be 'MAC-1 MAC-1 MAC-1 MAC-1 MAC-1'
        }
        It 'replaces a MAC without letters' {
            Get-Redacted 'client 001122334455' | Should -Be 'client MAC-1'
        }
        It 'replaces the DHCPv6 DUID completely' {
            Get-Redacted 'DUID . . : 00-01-00-01-2B-3C-4D-5E-02-00-5E-AA-BB-CC' | Should -Match '^DUID \. \. : [A-Z]+-1$'
        }
        It 'replaces the hex form of the time source address' {
            Get-Redacted 'ReferenceId: 0x0A010203 (source IP:  10.1.2.3)' | Should -Be 'ReferenceId: IP-1 (source IP:  IP-1)'
        }
    }

    Context 'networks' {
        It 'replaces foreign SSIDs of the neighbour scan everywhere' {
            $r = Get-Redacted "SSID 1 : Muster | Gast`n    Authentication : WPA2-Personal`n    BSSID 1 : 02:00:5e:00:00:01`nSSID 2 : Familie-Beispiel`nSSID 3 : `nseen Familie-Beispiel"
            $r | Should -Not -Match 'Muster|Gast|Familie|Beispiel'
            $r | Should -Match 'Authentication : WPA2-Personal'
            $r | Should -Match 'seen SSID-2$'
        }
        It 'replaces short, numeric and generic SSIDs only where they are a name' {
            $r = Get-Redacted "SSID 1 : AB`nSSID 2 : 2026`nSSID 3 : WLAN`n2026-01-02 WLAN-AutoConfig ABC AB"
            $r | Should -Match "SSID 1 : SSID-1`r?`nSSID 2 : SSID-2`r?`nSSID 3 : SSID-3`r?`n2026-01-02 WLAN-AutoConfig ABC AB$"
        }
        It 'does not replace parts of words' {
            Get-Redacted "SSID 1 : Conn`nConnection Conn" | Should -Match 'Connection SSID-1$'
        }
        It 'replaces SSIDs of filters and profiles' {
            $r = Get-Redacted "    SSID: `"Muster, Nord`", Type: Infrastructure`nProfile `"Beispiel 5G`"`n  SSID: Beispiel 5G | connectionType: ESS"
            $r | Should -Not -Match 'Muster|Nord|Beispiel'
            $r | Should -Match 'Type: Infrastructure'
            $r | Should -Match 'connectionType: ESS'
        }
        It 'replaces network names in NetworkProfile events' {
            $r = Get-Redacted '2026-01-02 03:04:05 | NetworkProfile/Operational | 10000 | Information | Network Connected Name: Muster Nord Desc: Muster Nord Type: Managed State: Connected'
            $r | Should -Not -Match 'Muster|Nord'
            $r | Should -Match 'Type: Managed State: Connected'
        }
        It 'uses the names found in the event data (any display language)' {
            $script:EventIdentifiers = @{}
            $record = [pscustomobject]@{ LogName = 'Microsoft-Windows-WLAN-AutoConfig/Operational' }
            $record | Add-Member ScriptMethod ToXml { '<Event xmlns="x"><EventData><Data Name="SSID">Muster Nord</Data><Data Name="Identity">amuster</Data><Data Name="ReasonCode">7</Data></EventData></Event>' }
            Add-EventIdentifier $record
            Get-Redacted 'nom Muster Nord, utilisateur amuster, 7' | Should -Match '^nom SSID-\d, utilisateur USER-\d, 7$'
        }
    }

    Context 'organisation' {
        It 'replaces the tenant name' {
            $r = Get-Redacted "TenantName : Muster AG`nWorkplaceTenantName : Beispiel GmbH`nAzureAdJoined : YES`nissued by Muster AG"
            $r | Should -Not -Match 'Muster|Beispiel'
            $r | Should -Match 'AzureAdJoined : YES'
        }
        It 'replaces customer host names and URLs but not Microsoft services' {
            $r = Get-Redacted "MdmUrl : https://mdm.example.org/muster/enroll`nMdmUrl : https://enrollment.manage.microsoft.com/enroll.svc`nServerNames=`"radius.example.net;nps.corp.example.com`"`ntime.windows.com muster.onmicrosoft.com \\files\muster"
            $r | Should -Not -Match 'example|muster|files'
            $r | Should -Match 'https://enrollment\.manage\.microsoft\.com/enroll\.svc'
            $r | Should -Match 'time\.windows\.com'
        }
        It 'replaces the proxy configuration' {
            $r = Get-Redacted "## Proxy (netsh winhttp show proxy)`n`n``````text`nCurrent WinHTTP proxy settings:`n`n    Proxy Server(s) :  http=proxy77:8080;https=proxy77:8080`n    Bypass List     :  *.example.org;intranet7;10.20.*;<local>`n```````n`n## Time`nproxy77"
            $r | Should -Not -Match 'proxy77|example|intranet7|10\.20'
            $r | Should -Match ':8080.*:8080'
            $r | Should -Match '<local>'
        }
        It 'replaces the time source' {
            $r = Get-Redacted "## Time synchronisation (w32tm)`n`nSource: DC77,0x8`n"
            $r | Should -Match 'Source: HOST-\d,0x8'
        }
        It 'replaces site, policy and group names of gpresult' {
            $r = Get-Redacted "## Group Policy (gpresult /R, first lines)`n`n    CN=Muster\, Anna,OU=Nord,DC=corp,DC=example,DC=com`n    Site Name:                   Musterstadt`n    Applied Group Policy Objects`n    -----------------------------`n        Default Domain Policy`n        Muster WLAN`n            Filtering:  Not Applied (Empty)`n        BUILTIN\Users`n        PC01$`n"
            $r | Should -Not -Match 'Muster|Anna|Nord|PC01'
            $r | Should -Match 'Default Domain Policy'
            $r | Should -Match 'Filtering:  Not Applied \(Empty\)'
            $r | Should -Match 'BUILTIN\\Users'
        }
        It 'replaces VPN and single-label DNS suffix names in ipconfig' {
            $r = Get-Redacted "PPP adapter Muster VPN:`n   Connection-specific DNS Suffix  . : muster7"
            $r | Should -Not -Match 'Muster'
        }
        It 'gives a certificate subject the same token in findings and lists' {
            $r = Get-Redacted "  * Client-auth certificate expires in 5 days: CN=Anna Muster, O=Muster AG (Cert:\CurrentUser\My).`n  Cert:\CurrentUser\My | CN=Anna Muster, O=Muster AG | issuer CN=Muster CA | expires 2026-01-07"
            $r | Should -Match 'DN-1 \| issuer DN-2 \| expires'
            $r | Should -Not -Match 'Anna|Muster'
            [regex]::Matches($r, 'DN-1\b').Count | Should -Be 2
        }
        It 'replaces certificate thumbprints with spaces like those without' {
            $hex = '0123456789abcdef0123456789abcdef01234567'
            Get-Redacted ("$hex " + ($hex -replace '(..)(?!$)', '$1 ')) | Should -Be 'THUMB-1 THUMB-1'
        }
    }

    Context 'shortened text' {
        It 'drops cut words next to an omission' {
            $r = Get-Redacted "line one`nIdentity of anna.mus`n[... 120 characters omitted ...]`nter@example.com more`nline two`nUser anna.mus ... ster failed | ...uster done"
            $r | Should -Not -Match 'mus|ster'
            $r | Should -Match '120 characters omitted'
            $r | Should -Match 'line one'
            $r | Should -Match 'line two'
        }
        It 'drops the rest of a cut network or user name (<_>)' -ForEach @(
            'FAILED | ...ter Gast Nord BSS-Typ: Infrastruktur Fehlerursache: getrennt'
            'Interface GUID: {012 ... ter Gast Nord BSS Type: Infrastructure Reason: getrennt'
            'Identity: Anna Gast Nord ... a Gast Nord User: amuster Domain: CORP Reason: getrennt'
        ) {
            $r = Get-Redacted $_
            $r | Should -Not -Match 'Gast|Nord|Anna'
            $r | Should -Match 'getrennt'
        }
        It 'keeps the rest of a cut failure reason' {
            Get-Redacted 'GUID: {012 ... reason handshake timed out RSSI: 255' | Should -Be 'GUID: ... handshake timed out RSSI: 255'
        }
    }

    Context 'values that must stay readable' {
        It 'keeps <_>' -ForEach @(
            'DriverVersion      : 10.0.26100.1'
            'DriverVersion      : 23.60.1.2'
            '    Version                   : 23.60.1.2'
            '    Driver 23.60.1.2 (2024-02-20) by Intel'
            "  * Adapter 'WLAN': driver is older than 2 years (2023-01-01, 22.250.1.2)."
            'OS              : Microsoft Windows 11 Enterprise 10.0.26200 (build 26200)'
            '2026-01-02 03:04:05.678 | 80 | 03:04:05 | 2026-01-02T03:04:05Z | 202601020304'
            'OID 1.3.6.1.5.5.7.3.2, 802.11ax, 802.1X, 2.4 GHz, 0x80070005'
            'Binary sources (.evtx, .etl, .cab, PSR), netsh.exe, oem12.inf, C:\Windows\System32\drivers\Netwtw10.sys'
            'HardWareID : {PCI\VEN_8086&DEV_06F0&SUBSYS_00748086, PCI\VEN_8086&DEV_06F0}'
            'WARN | 08_LLM\llm_report.md (single file) | exit code 1'
            'Identity: NULL User: NULL Domain: NULL Reason: none'
        ) {
            Get-Redacted $_ | Should -Be $_
        }
    }

    Context 'mapping' {
        It 'writes the map next to the run folder, one row per token' {
            Get-Redacted 'CORP\amuster 10.1.2.3 10.1.2.3 PC01' | Out-Null
            $script:RedactionMapPath | Should -Be (Join-Path $script:OutDir 'PC01_20260102_030405_redaction_map.csv')
            $map = @(Import-Csv -LiteralPath $script:RedactionMapPath)
            @($map | Where-Object { $_.Original -eq '10.1.2.3' }) | Should -HaveCount 1
            @($map.Token | Select-Object -Unique).Count | Should -Be $map.Count
            @(Get-ChildItem -LiteralPath $script:RunDir -Recurse -Filter '*redaction_map*') | Should -HaveCount 0
        }
    }
}

Describe 'New-LlmReport with New-RedactedReport' {
    It 'leaves no identifying value of a complete report readable' {
        Initialize-Run
        $OutputPath = $script:OutDir
        $null = $OutputPath
        $LlmReportMaxKB = 300; $Scenario = 'Wireless'; $SnapshotOnly = $false; $EventLogDays = 7
        $null = $LlmReportMaxKB, $Scenario, $SnapshotOnly, $EventLogDays
        $script:StartTime = [datetime]'2026-01-02T03:00:00'
        $script:LocationBlocked = $false
        $script:TraceCsv = $null
        $script:EtwInfo = 'ok'
        $script:TraceMode = 'ndis'
        $script:Manifest = @([pscustomobject]@{ Step = 'gpresult'; Status = 'WARN'; Detail = 'exit code 1' })
        $script:SummaryText = @('Host            : PC01', 'User            : CORP\adm-support', '    Driver 23.60.1.2 (2024-02-20) by Intel')
        $msg = (Format-Event $script:Event12013De 'amuster@example.com', 'amuster', 'CORP') -replace '^.*?\| Fehler \| ', ''
        $script:Timeline = @([pscustomobject]@{ Time = [datetime]'2026-01-02T03:04:05'; Log = 'WLAN-AutoConfig/Operational'; Id = 12013; LevelId = 2; Level = 'Fehler'; Provider = 'x'; Message = $msg })
        'x' | Out-File (Join-Path $script:Dir.Monitor 'wlan_neighbour_aps.log')
        $scan = "===== 2026-01-02 03:01:00 =====`nSSID 1 : Nachbar Beispiel`n    BSSID 1 : 02:00:5e:00:00:09`n"
        $scan | Out-File (Join-Path $script:Dir.Monitor 'wlan_neighbour_aps.log') -Encoding utf8
        "   IPv6-Adresse. . . : 2001:db8::77(Bevorzugt)`n   DNS-Server  . . . : 10.1.2.3" | Out-File (Join-Path $script:Dir.Network 'ipconfig_all.txt') -Encoding utf8
        '  TenantName : Muster AG' | Out-File (Join-Path $script:Dir.System 'dsregcmd_status.txt') -Encoding utf8

        New-LlmReport
        New-RedactedReport
        $plain = Get-Content -LiteralPath $script:LlmReportPath -Raw -Encoding UTF8
        $r = Get-Content -LiteralPath $script:RedactedPath -Raw -Encoding UTF8
        $secrets = 'PC01|CORP|adm-support|muster|example|Nachbar|Beispiel|Office|02:00:5e|2001:db8|10\.1\.2\.3'
        $plain | Should -Match $secrets
        $r | Should -Not -Match $secrets
        $r | Should -Match 'Driver 23\.60\.1\.2'
        # the report's own text is not touched
        $r | Should -Match ([regex]::Escape('This file was generated by Collect-WifiLogs.ps1 for analysis by a person or an LLM.'))
        @([regex]::Matches($r, '(?m)^## .+')).Count | Should -Be @([regex]::Matches($plain, '(?m)^## .+')).Count
    }
}

Describe 'Collect-WifiLogs.ps1' {
    It 'is pure ASCII' {
        @([IO.File]::ReadAllBytes($script:SourcePath) | Where-Object { $_ -gt 127 }) | Should -HaveCount 0
    }
}
