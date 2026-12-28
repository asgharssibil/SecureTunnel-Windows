function Get-WitnessComponent {
    $paths=@(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -PolicyStore ActiveStore | Select-Object -ExpandProperty InterfaceIndex -Unique)
    if($paths.Count -ne 1){throw 'BLOCKED ambiguous primary uplink'}
    $ifIndex=$paths[0]
    $mac=(Get-NetAdapter -InterfaceIndex $ifIndex).MacAddress
    if(!$mac){throw 'BLOCKED missing uplink identity'}
    $listing=(& pktmon.exe list --all | Out-String)
    if($LASTEXITCODE){throw 'BLOCKED component list unavailable'}
    $matchesFound=@([regex]::Matches($listing,'(?im)^\s*Id\s*:\s*(\d+)\s*\r?\n\s*Driver\s*:[^\r\n]*\r?\n\s*MAC Address\s*:\s*'+[regex]::Escape($mac)+'\s*\r?\n\s*ifIndex\s*:\s*'+$ifIndex+'\b'))
    if($matchesFound.Count -ne 1){throw 'BLOCKED missing or ambiguous packet monitor ID'}
    $id=[int]$matchesFound[0].Groups[1].Value
    Write-Host "EVIDENCE selected interface index=$ifIndex pktmon component=$id (MAC matched)"
    return $id
}
