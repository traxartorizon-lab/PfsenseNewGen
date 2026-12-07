<#
Temporary build egress for one reviewed laboratory VM. By default this script
prints a pure plan and does not query Hyper-V or change the host. Apply requires
an administrative token and a fresh RunId. Resolve and review the Netgate DNS
targets immediately before Apply: these ACLs filter IP/port, not FQDN, SNI or
URL, and cannot refresh a CDN allowlist or enforce its DNS TTL automatically.
The existing Default Switch supplies NAT/DHCP. No NAT, routes, physical adapter,
host firewall, host IPv6 setting, account or group is modified here.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][Guid]$DefaultSwitchId,
    [Parameter(Mandatory=$true)][string[]]$ApprovedHttpsIPv4,
    [ValidatePattern('^[A-Za-z0-9\\:{}_.-]{1,256}$')][string]$WANAdapterId,
    [ValidatePattern('^[a-f0-9]{32}$')][string]$RunId,
    [switch]$Apply
)

$ErrorActionPreference='Stop'
$vmName='PfsenseLigth-Lab'
$privateWanName='PfsenseLigth-BuildWAN'
$privateLanName='PfsenseLigth-TestLAN'
$projectRoot=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))

function Test-StrictIPv4([string]$Value) {
    if ($Value -notmatch '^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$') { return $false }
    foreach ($part in $Value.Split('.')) { if ([int]$part -gt 255) { return $false } }
    return $true
}

function Test-PublicIPv4([string]$Value) {
    if (-not (Test-StrictIPv4 $Value)) { return $false }
    $b=@($Value.Split('.') | ForEach-Object { [int]$_ })
    if ($b[0] -eq 0 -or $b[0] -eq 10 -or $b[0] -eq 127 -or $b[0] -ge 224) { return $false }
    if ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127) { return $false }
    if ($b[0] -eq 169 -and $b[1] -eq 254) { return $false }
    if ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) { return $false }
    if ($b[0] -eq 192 -and (($b[1] -eq 168) -or ($b[1] -eq 0 -and $b[2] -in 0,2) -or ($b[1] -eq 88 -and $b[2] -eq 99))) { return $false }
    if ($b[0] -eq 198 -and ($b[1] -in 18,19 -or ($b[1] -eq 51 -and $b[2] -eq 100))) { return $false }
    if ($b[0] -eq 203 -and $b[1] -eq 0 -and $b[2] -eq 113) { return $false }
    return $true
}

function Get-ExpectedRules([string]$Gateway) {
    $rules=New-Object System.Collections.Generic.List[object]
    $rules.Add([ordered]@{Action='Deny';Direction='Inbound';RemoteIPAddress='0.0.0.0/0';Weight=100;Stateful=$false})
    $rules.Add([ordered]@{Action='Deny';Direction='Outbound';RemoteIPAddress='0.0.0.0/0';Weight=101;Stateful=$false})
    $rules.Add([ordered]@{Action='Deny';Direction='Inbound';RemoteIPAddress='::/0';Weight=60000;Stateful=$false})
    $rules.Add([ordered]@{Action='Deny';Direction='Outbound';RemoteIPAddress='::/0';Weight=60001;Stateful=$false})
    # DHCP broadcast replies do not share the original five-tuple: use narrow
    # explicit rules rather than a stateful wildcard or an entire private subnet.
    $rules.Add([ordered]@{Action='Allow';Direction='Outbound';RemoteIPAddress='255.255.255.255';Protocol='UDP';LocalPort='68';RemotePort='67';Weight=30000;Stateful=$false})
    $rules.Add([ordered]@{Action='Allow';Direction='Outbound';RemoteIPAddress=$Gateway;Protocol='UDP';LocalPort='68';RemotePort='67';Weight=30001;Stateful=$false})
    $rules.Add([ordered]@{Action='Allow';Direction='Inbound';RemoteIPAddress=$Gateway;Protocol='UDP';LocalPort='68';RemotePort='67';Weight=30002;Stateful=$false})
    $weight=20000
    foreach ($address in @('1.1.1.1',$Gateway)) {
        foreach ($protocol in @('UDP','TCP')) {
            $rules.Add([ordered]@{Action='Allow';Direction='Outbound';RemoteIPAddress=$address;Protocol=$protocol;RemotePort='53';Weight=$weight;Stateful=$true;IdleSessionTimeout=60})
            $weight++
        }
    }
    foreach ($address in $ApprovedHttpsIPv4) {
        $rules.Add([ordered]@{Action='Allow';Direction='Outbound';RemoteIPAddress=$address;Protocol='TCP';RemotePort='443';Weight=$weight;Stateful=$true;IdleSessionTimeout=120})
        $weight++
    }
    foreach ($rule in $rules) {
        $rule.LocalIPAddress=if ($rule.RemoteIPAddress -eq '::/0') { '::/0' } else { '0.0.0.0/0' }
        if ([int]$rule.Weight -lt 1 -or [int]$rule.Weight -gt 65535) { throw 'ACL weight must be between one and 65535.' }
        if ($rule.Stateful -and ([int]$rule.IdleSessionTimeout -lt 1 -or [int]$rule.IdleSessionTimeout -gt 65535)) { throw 'Stateful timeout must be between one and 65535.' }
    }
    return $rules.ToArray()
}

function Normalize-AclAddress([string]$Value) {
    if ([string]::IsNullOrEmpty($Value) -or $Value -in '*','ANY') { return 'ANY' }
    $parts=$Value.Split('/')
    if ($parts.Count -gt 2) { throw 'Unexpected ACL address representation.' }
    $ip=[Net.IPAddress]::Parse($parts[0])
    $canonical=$ip.ToString()
    if ($parts.Count -eq 2) {
        if ($parts[1] -notmatch '^\d{1,3}$') { throw 'Unexpected ACL prefix.' }
        $prefix=[int]$parts[1]
        $full=if ($ip.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork) { 32 } else { 128 }
        if ($prefix -lt 0 -or $prefix -gt $full) { throw 'Unexpected ACL prefix.' }
        if ($prefix -ne $full) { $canonical += '/'+$prefix }
    }
    return $canonical
}

function Normalize-AclPort([string]$Value) {
    if ([string]::IsNullOrEmpty($Value) -or $Value -in '*','ANY') { return 'ANY' }
    if ($Value -notmatch '^\d{1,5}$' -or [int]$Value -gt 65535) { throw 'Unexpected ACL port representation.' }
    return ([int]$Value).ToString()
}

function Get-RuleSignature($Rule) {
    $protocol=[string]$Rule.Protocol
    if ([string]::IsNullOrEmpty($protocol) -or $protocol -in '*','ANY') { $protocol='ANY' }
    elseif ($protocol -in 'TCP','6') { $protocol='6' }
    elseif ($protocol -in 'UDP','17') { $protocol='17' }
    else { throw 'Unexpected ACL protocol.' }
    $timeout=0
    # A stateless ACL has no idle session; providers may report the unused MOF
    # default 255. It does not change the packet permission being compared.
    if ($Rule.Stateful -and $null -ne $Rule.IdleSessionTimeout) { $timeout=[int]$Rule.IdleSessionTimeout }
    $isolation=0
    if ($null -ne $Rule.IsolationID) { $isolation=[int]$Rule.IsolationID }
    return ([ordered]@{
        Action=[string]$Rule.Action;Direction=[string]$Rule.Direction
        LocalIPAddress=(Normalize-AclAddress ([string]$Rule.LocalIPAddress))
        RemoteIPAddress=(Normalize-AclAddress ([string]$Rule.RemoteIPAddress))
        LocalPort=(Normalize-AclPort ([string]$Rule.LocalPort));RemotePort=(Normalize-AclPort ([string]$Rule.RemotePort))
        Protocol=$protocol;Weight=[int]$Rule.Weight;Stateful=[bool]$Rule.Stateful
        IdleSessionTimeout=$timeout;IsolationID=$isolation
    } | ConvertTo-Json -Compress)
}

function Get-MissingExpectedRules($Adapter,$ExpectedRules) {
    if (@(Get-VMNetworkAdapterAcl -VMNetworkAdapter $Adapter -ErrorAction Stop).Count -ne 0) { throw 'Unexpected basic ACL present.' }
    $actual=@(Get-VMNetworkAdapterExtendedAcl -VMNetworkAdapter $Adapter -ErrorAction Stop)
    if ($actual.Count -gt 64) { throw 'Unexpected ACL count.' }
    $script:AclReadbackForReview=@($actual | Select-Object Action,Direction,LocalIPAddress,RemoteIPAddress,LocalPort,RemotePort,Protocol,Weight,Stateful,IdleSessionTimeout,IsolationID)
    $expectedIndex=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    foreach ($rule in $ExpectedRules) { $expectedIndex.Add((Get-RuleSignature $rule),$rule) }
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($rule in $actual) {
        $key=Get-RuleSignature $rule
        if (-not $seen.Add($key)) { throw 'Duplicate existing ACL refused.' }
        if (-not $expectedIndex.ContainsKey($key)) { throw 'Existing ACL is outside the exact approved rule set.' }
    }
    foreach ($rule in $ExpectedRules) {
        if (-not $seen.Contains((Get-RuleSignature $rule))) { $rule }
    }
}

function Assert-ExactAcl($Adapter,$ExpectedRules) {
    if (@(Get-VMNetworkAdapterAcl -VMNetworkAdapter $Adapter -ErrorAction Stop).Count -ne 0) { throw 'Unexpected basic ACL present.' }
    $actual=@(Get-VMNetworkAdapterExtendedAcl -VMNetworkAdapter $Adapter -ErrorAction Stop)
    if ($actual.Count -gt 64) { throw 'Unexpected ACL count.' }
    $script:AclReadbackForReview=@($actual | Select-Object Action,Direction,LocalIPAddress,RemoteIPAddress,LocalPort,RemotePort,Protocol,Weight,Stateful,IdleSessionTimeout,IsolationID)
    $actualKeys=@($actual | ForEach-Object { Get-RuleSignature $_ } | Sort-Object)
    $expectedKeys=@($ExpectedRules | ForEach-Object { Get-RuleSignature $_ } | Sort-Object)
    if ($actualKeys.Count -eq $expectedKeys.Count -and @(Compare-Object -ReferenceObject $expectedKeys -DifferenceObject $actualKeys).Count -eq 0) {
        return [ordered]@{profile='original_rules';count=$actual.Count}
    }
    # Some Hyper-V providers expose a stateful rule in both directions. Accept
    # only that complete, exact representation; never arbitrary extra rules.
    $withMirrors=@($ExpectedRules)
    foreach ($rule in $ExpectedRules) {
        if ($rule.Stateful) {
            $mirror=[ordered]@{}
            foreach ($key in $rule.Keys) { $mirror[$key]=$rule[$key] }
            $mirror.Direction=if ($rule.Direction -eq 'Outbound') { 'Inbound' } else { 'Outbound' }
            $withMirrors += ,$mirror
        }
    }
    $mirrorKeys=@($withMirrors | ForEach-Object { Get-RuleSignature $_ } | Sort-Object)
    if ($actualKeys.Count -eq $mirrorKeys.Count -and @(Compare-Object -ReferenceObject $mirrorKeys -DifferenceObject $actualKeys).Count -eq 0) {
        return [ordered]@{profile='exact_stateful_mirrors';count=$actual.Count}
    }
    throw ('ACL readback differs from approved plan: expected '+$expectedKeys.Count+' original rules, observed '+$actual.Count+'.')
}

if ($DefaultSwitchId -eq [Guid]::Empty) { throw 'Default Switch ID must be explicit.' }
if ($ApprovedHttpsIPv4.Count -lt 1 -or $ApprovedHttpsIPv4.Count -gt 16) { throw 'Approve between one and sixteen HTTPS IPv4 addresses.' }
if (@($ApprovedHttpsIPv4 | Sort-Object -Unique).Count -ne $ApprovedHttpsIPv4.Count) { throw 'Duplicate HTTPS address.' }
foreach ($address in $ApprovedHttpsIPv4) { if (-not (Test-PublicIPv4 $address)) { throw 'HTTPS approval requires canonical public IPv4 literals.' } }

if (-not $Apply) {
    [ordered]@{
        status='plan_only';vm=$vmName;wanCurrentlyOn=$privateWanName;lanRemainsOn=$privateLanName
        wanAdapterId=$WANAdapterId;disconnectedWanRequiresExplicitId=$true
        defaultSwitchId=$DefaultSwitchId.ToString();httpsIPv4=$ApprovedHttpsIPv4
        gatewayDiscovery='unique Preferred IPv4 on MAC-mapped management adapter during Apply'
        rules=@(Get-ExpectedRules '<default-switch-gateway>')
        hostQueriesMade=$false;hostMutationsMade=$false
        dnsFreshnessEnforced=$false;fqdnFiltering=$false;packetIsolationValidated=$false
    } | ConvertTo-Json -Depth 6
    return
}

if ([string]::IsNullOrEmpty($RunId)) { throw 'Apply requires a fresh RunId.' }
$resultDirectory=Join-Path $projectRoot 'artifacts\lab-setup'
$resultPath=Join-Path $resultDirectory ($RunId+'.json')
if (-not $resultPath.StartsWith($projectRoot+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)) { throw 'Invalid result path.' }
foreach ($directory in @((Join-Path $projectRoot 'artifacts'),$resultDirectory)) {
    if (Test-Path -LiteralPath $directory -ErrorAction Stop) {
        if ((Get-Item -LiteralPath $directory -ErrorAction Stop).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Linked result directory refused.' }
    } else { New-Item -ItemType Directory -Path $directory -ErrorAction Stop | Out-Null }
}
$statusStream=[IO.File]::Open($resultPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
$statusEncoding=[Text.UTF8Encoding]::new($false)
function Write-ApplyStatus($Status) {
    $bytes=$statusEncoding.GetBytes(($Status | ConvertTo-Json -Depth 5))
    $statusStream.Position=0
    $statusStream.SetLength(0)
    $statusStream.Write($bytes,0,$bytes.Length)
    $statusStream.Flush()
}
$wan=$null
$scopeValidated=$false
$result=$null
$script:AclReadbackForReview=@()
try {
    Write-ApplyStatus ([ordered]@{status='pending';runId=$RunId})
    $administrator=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $administrator) { throw 'Administrative session required.' }
    Import-Module Hyper-V -ErrorAction Stop
    if ((Get-Service -Name vmms -ErrorAction Stop).Status -ne 'Running') { throw 'VMMS must be running.' }
    $vm=Get-VM -Name $vmName -ErrorAction Stop
    $expectedConfiguration=Join-Path $PSScriptRoot 'vm\PfsenseLigth-Lab'
    $expectedDisk=Join-Path $PSScriptRoot 'vm\PfsenseLigth-Lab.vhdx'
    $disks=@(Get-VMHardDiskDrive -VM $vm -ErrorAction Stop)
    if ($vm.Generation -ne 2 -or $vm.ConfigurationLocation -ne $expectedConfiguration -or $disks.Count -ne 1 -or $disks[0].Path -ne $expectedDisk) { throw 'Unexpected VM ownership.' }
    $adapters=@(Get-VMNetworkAdapter -VM $vm -ErrorAction Stop)
    $lanCandidates=@($adapters | Where-Object SwitchName -eq $privateLanName)
    if ([string]::IsNullOrEmpty($WANAdapterId)) {
        $wanCandidates=@($adapters | Where-Object SwitchName -eq $privateWanName)
        if ($wanCandidates.Count -eq 0) { throw 'A disconnected WAN requires its observed WANAdapterId.' }
    } else { $wanCandidates=@($adapters | Where-Object Id -eq $WANAdapterId) }
    if ($adapters.Count -ne 2 -or $wanCandidates.Count -ne 1 -or $lanCandidates.Count -ne 1 -or $wanCandidates[0].Id -eq $lanCandidates[0].Id) { throw 'Expected one exact WAN and one distinct private LAN.' }
    $wan=$wanCandidates[0]
    $lan=$lanCandidates[0]
    if (-not [string]::IsNullOrEmpty([string]$wan.SwitchName) -and $wan.SwitchName -ne $privateWanName) { throw 'WAN must be disconnected or on its reserved Private switch.' }
    if ((Get-VMSwitch -Name $privateWanName -ErrorAction Stop).SwitchType.ToString() -ne 'Private' -or (Get-VMSwitch -Name $privateLanName -ErrorAction Stop).SwitchType.ToString() -ne 'Private') { throw 'Initial networks must both be Private.' }
    $scopeValidated=$true
    if (@(Get-VMNetworkAdapterAcl -VMNetworkAdapter $wan -ErrorAction Stop).Count -ne 0) { throw 'Pre-existing basic WAN ACLs refused.' }
    $destination=Get-VMSwitch -Id $DefaultSwitchId -ErrorAction Stop
    if ($destination.SwitchType.ToString() -ne 'Internal') { throw 'Approved Default Switch must be Internal.' }
    $management=@(Get-VMNetworkAdapter -ManagementOS -SwitchName $destination.Name -ErrorAction Stop | Where-Object { $_.SwitchId -eq $DefaultSwitchId })
    if ($management.Count -ne 1) { throw 'Expected one management adapter on approved switch.' }
    $managementMac=([string]$management[0].MacAddress).Replace('-','').Replace(':','').ToUpperInvariant()
    if ($managementMac -notmatch '^[0-9A-F]{12}$' -or $managementMac -eq '000000000000') { throw 'Invalid management MAC.' }
    $hostAdapters=@(Get-NetAdapter -IncludeHidden -ErrorAction Stop | Where-Object { ([string]$_.MacAddress).Replace('-','').Replace(':','').ToUpperInvariant() -eq $managementMac })
    if ($hostAdapters.Count -ne 1) { throw 'Management MAC does not identify one host adapter.' }
    $gatewayAddresses=@(Get-NetIPAddress -InterfaceIndex $hostAdapters[0].InterfaceIndex -AddressFamily IPv4 -AddressState Preferred -ErrorAction Stop)
    if ($gatewayAddresses.Count -ne 1 -or -not (Test-StrictIPv4 ([string]$gatewayAddresses[0].IPAddress))) { throw 'Expected one Preferred gateway IPv4.' }
    $gateway=[string]$gatewayAddresses[0].IPAddress
    if ($gateway -notmatch '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)') { throw 'Default Switch gateway must use a canonical private IPv4 address.' }
    $hostAddresses=@((Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop).IPAddress)
    if ($hostAddresses -contains '1.1.1.1') { throw 'Public DNS endpoint collides with a host address.' }
    foreach ($address in $ApprovedHttpsIPv4) { if ($hostAddresses -contains $address) { throw 'A host address cannot be approved as a remote HTTPS endpoint.' } }
    $rules=@(Get-ExpectedRules $gateway)
    $missing=@(Get-MissingExpectedRules $wan $rules)
    if (-not [string]::IsNullOrEmpty([string]$wan.SwitchName)) {
        Disconnect-VMNetworkAdapter -VMNetworkAdapter $wan -ErrorAction Stop
    }
    $detached=@(Get-VMNetworkAdapter -VM $vm -ErrorAction Stop | Where-Object Id -eq $wan.Id)
    if ($detached.Count -ne 1 -or -not [string]::IsNullOrEmpty([string]$detached[0].SwitchName)) { throw 'WAN detachment readback failed.' }
    $wan=$detached[0]
    $missing=@(Get-MissingExpectedRules $wan $rules)
    # Resume only an exact subset of this plan. Preserve approved entries and
    # add missing denies first; no ACL is deleted or replaced automatically.
    foreach ($rule in $missing) {
        $parameters=@{}
        foreach ($key in $rule.Keys) { $parameters[$key]=$rule[$key] }
        Add-VMNetworkAdapterExtendedAcl -VMNetworkAdapter $wan @parameters -ErrorAction Stop
    }
    $readback=Assert-ExactAcl $wan $rules
    $currentDestination=Get-VMSwitch -Id $DefaultSwitchId -ErrorAction Stop
    $currentGateway=@(Get-NetIPAddress -InterfaceIndex $hostAdapters[0].InterfaceIndex -AddressFamily IPv4 -AddressState Preferred -ErrorAction Stop)
    $currentHostAddresses=@((Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop).IPAddress)
    if ($currentDestination.SwitchType.ToString() -ne 'Internal' -or $currentGateway.Count -ne 1 -or $currentGateway[0].IPAddress -ne $gateway) { throw 'Gateway or destination switch changed during preparation.' }
    foreach ($address in $ApprovedHttpsIPv4) { if ($currentHostAddresses -contains $address) { throw 'Host address changed into an approved endpoint.' } }
    if ($currentHostAddresses -contains '1.1.1.1') { throw 'Host address changed into the public DNS endpoint.' }
    $beforeConnect=@(Get-VMNetworkAdapter -VM $vm -ErrorAction Stop)
    $currentLan=@($beforeConnect | Where-Object Id -eq $lan.Id)
    $currentWan=@($beforeConnect | Where-Object Id -eq $wan.Id)
    if ($beforeConnect.Count -ne 2 -or $currentLan.Count -ne 1 -or $currentWan.Count -ne 1 -or $currentLan[0].SwitchName -ne $privateLanName -or -not [string]::IsNullOrEmpty([string]$currentWan[0].SwitchName) -or (Get-VMSwitch -Name $privateLanName -ErrorAction Stop).SwitchType.ToString() -ne 'Private') { throw 'Adapter topology changed before connect.' }
    $null=Assert-ExactAcl $currentWan[0] $rules
    Connect-VMNetworkAdapter -VMNetworkAdapter $currentWan[0] -VMSwitch $currentDestination -ErrorAction Stop
    $connected=@(Get-VMNetworkAdapter -VM $vm -ErrorAction Stop | Where-Object Id -eq $wan.Id)
    if ($connected.Count -ne 1 -or $connected[0].SwitchId -ne $DefaultSwitchId) { throw 'WAN connection readback failed.' }
    $null=Assert-ExactAcl $connected[0] $rules
    $result=[ordered]@{
        status='configured';runId=$RunId;checkedAt=[DateTime]::UtcNow.ToString('o');vm=$vmName
        defaultSwitchId=$DefaultSwitchId.ToString();gatewayIPv4=$gateway;approvedHttpsIPv4=$ApprovedHttpsIPv4
        lanPrivate=$true;wanConnected=$true;expectedRules=$rules.Count;observedRules=$readback.count;aclProfile=$readback.profile
        rulesAdded=$missing.Count;wanAdapterId=[string]$wan.Id
        hostNatChanged=$false;physicalAdaptersChanged=$false;hostSecuritySettingsChanged=$false
        fqdnFiltering=$false;dnsFreshnessEnforced=$false;internetAccessValidated=$false;packetIsolationValidated=$false
    }
    Write-ApplyStatus $result
} catch {
    $message=$_.Exception.Message
    $errorLine=$_.InvocationInfo.ScriptLineNumber
    $disconnected=$false
    if ($scopeValidated -and $null -ne $wan) {
        try {
            Disconnect-VMNetworkAdapter -VMNetworkAdapter $wan -ErrorAction Stop
            $remaining=@(Get-VMNetworkAdapter -VMName $vmName -ErrorAction Stop | Where-Object Id -eq $wan.Id)
            $disconnected=($remaining.Count -eq 1 -and [string]::IsNullOrEmpty([string]$remaining[0].SwitchName))
        } catch { $message += ' Disconnect could not be confirmed: '+$_.Exception.Message }
        try {
            $script:AclReadbackForReview=@(Get-VMNetworkAdapterExtendedAcl -VMNetworkAdapter $wan -ErrorAction Stop | Select-Object Action,Direction,LocalIPAddress,RemoteIPAddress,LocalPort,RemotePort,Protocol,Weight,Stateful,IdleSessionTimeout,IsolationID)
        } catch { $message += ' ACL readback could not be collected: '+$_.Exception.Message }
    }
    $result=[ordered]@{status='failed';runId=$RunId;checkedAt=[DateTime]::UtcNow.ToString('o');message=$message;errorLine=$errorLine;wanDisconnectConfirmed=$disconnected;scopeValidated=$scopeValidated;aclReadback=$script:AclReadbackForReview}
    Write-ApplyStatus $result
} finally { $statusStream.Dispose() }
$result | ConvertTo-Json -Depth 5
if ($result.status -ne 'configured') { exit 1 }
