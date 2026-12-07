# Offline contract checks; no Hyper-V module, administrator token or Pester needed.
# Run: powershell.exe -NoProfile -File .\test\lab-plan.tests.ps1
$ErrorActionPreference='Stop'
$script:BlockedHostOperationAttempts=0

function Assert-Condition([bool]$Condition,[string]$Message) {
    if (-not $Condition) { throw $Message }
}

function Stop-HostOperation {
    $script:BlockedHostOperationAttempts++
    throw 'The default plan attempted a host query or mutation.'
}

# These are deliberately failing substitutes, not simulations of Hyper-V.
# A default-plan regression must fail before touching VM, networking or files.
foreach ($command in @(
    'Get-VM','Get-VMSwitch','Get-VMHardDiskDrive','Get-VMNetworkAdapter',
    'Get-VMNetworkAdapterAcl','Get-VMNetworkAdapterExtendedAcl',
    'Get-NetAdapter','Get-NetIPAddress','Get-Service','Get-Item','Test-Path',
    'Import-Module','New-Item','Add-VMNetworkAdapterExtendedAcl',
    'Remove-VMNetworkAdapterExtendedAcl','Disconnect-VMNetworkAdapter',
    'Connect-VMNetworkAdapter'
)) {
    Set-Item -Path ('Function:\'+$command) -Value { Stop-HostOperation }
}

$egressScript=[IO.Path]::GetFullPath([IO.Path]::Combine($PSScriptRoot,'..','lab','Enable-BuildEgress.ps1'))
$switchId=[Guid]'11111111-1111-1111-1111-111111111111'
$approved=@('208.123.73.69','208.123.73.207','208.123.73.209')
$planText=& $egressScript -DefaultSwitchId $switchId -ApprovedHttpsIPv4 $approved
$plan=$planText | ConvertFrom-Json
$rules=@($plan.rules)
Assert-Condition ($plan.status -eq 'plan_only') 'Default invocation must return a plan.'
Assert-Condition (-not $plan.hostQueriesMade -and -not $plan.hostMutationsMade) 'Plan must declare no host operations.'
Assert-Condition ($rules.Count -gt 0) 'Plan must contain its proposed ACL rules.'

foreach ($rule in $rules) {
    $weight=[double]$rule.Weight
    Assert-Condition ($weight -ge 1 -and $weight -le [uint16]::MaxValue -and [math]::Floor($weight) -eq $weight) 'ACL weight exceeds the native UInt16 contract.'
}

$allows=@($rules | Where-Object Action -eq 'Allow')
Assert-Condition ($allows.Count -gt 0) 'Plan must offer constrained build traffic.'
$maxAllowWeight=($allows.Weight | Measure-Object -Maximum).Maximum
foreach ($direction in @('Inbound','Outbound')) {
    $ipv6Deny=@($rules | Where-Object { $_.Action -eq 'Deny' -and $_.Direction -eq $direction -and $_.RemoteIPAddress -eq '::/0' })
    Assert-Condition ($ipv6Deny.Count -eq 1) ('Missing unambiguous IPv6 denial: '+$direction)
    Assert-Condition (-not $ipv6Deny[0].Stateful -and $ipv6Deny[0].Weight -gt $maxAllowWeight) 'IPv6 denial must precede all allows and be stateless.'
}

function Test-PortIncludes443([string]$Port) {
    if ([string]::IsNullOrEmpty($Port) -or $Port -in 'ANY','*') { return $true }
    if ($Port -match '^\d+$') { return [int]$Port -eq 443 }
    if ($Port -match '^(\d+)-(\d+)$') { return [int]$Matches[1] -le 443 -and [int]$Matches[2] -ge 443 }
    throw 'Unsupported port expression in plan.'
}

# Include wildcard/range permissions so a broad allow cannot hide behind a
# separate set of three correct-looking HTTPS entries.
$https=@($allows | Where-Object { Test-PortIncludes443 ([string]$_.RemotePort) })
Assert-Condition ($https.Count -eq 3) 'Exactly three remote HTTPS permissions are expected; no global 443 allow.'
foreach ($rule in $https) {
    Assert-Condition ($rule.Direction -eq 'Outbound' -and $rule.Protocol -eq 'TCP' -and $rule.RemotePort -eq '443' -and $rule.Stateful) 'HTTPS must be an outbound, stateful TCP 443 permission.'
    Assert-Condition ($approved -contains $rule.RemoteIPAddress) 'HTTPS permission escaped the approved endpoint set.'
}
$httpsAddresses=@($https.RemoteIPAddress | Sort-Object)
$expectedAddresses=@($approved | Sort-Object)
Assert-Condition (@(Compare-Object -ReferenceObject $expectedAddresses -DifferenceObject $httpsAddresses).Count -eq 0) 'HTTPS endpoints must match the three approved literals exactly.'

$invalid=@(
    '10.0.0.1','172.16.0.1','192.168.0.1','127.0.0.1',
    '100.64.0.1','169.254.0.1','198.18.0.1','192.0.2.1',
    '198.51.100.1','203.0.113.1','224.0.0.1','255.255.255.255',
    '208.123.073.69','1.2.3.999','1.1.1.1;cmd','::1'
)
foreach ($endpoint in $invalid) {
    $rejected=$false
    try { $null=& $egressScript -DefaultSwitchId $switchId -ApprovedHttpsIPv4 @($endpoint) }
    catch { $rejected=$true }
    Assert-Condition $rejected ('Invalid endpoint accepted: '+$endpoint)
}
Assert-Condition ($script:BlockedHostOperationAttempts -eq 0) 'A failing host-operation substitute was invoked.'
[ordered]@{
    status='passed';groups=5;invalidEndpointsRejected=$invalid.Count
    hostOperationAttempts=$script:BlockedHostOperationAttempts
    powershellVersion=$PSVersionTable.PSVersion.ToString()
} | ConvertTo-Json -Compress
