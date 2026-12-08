#Requires -Version 5.1
<#
Runs the global kill-switch candidate through the lab harness INSIDE a
disposable Windows VM, then removes it and proves it is gone.

This script installs a persistent WFP policy that blocks all traffic. Run it
only in an isolated guest with an independent hypervisor console and a
snapshot taken beforehand. On a real machine a mistake here can leave the
system without network access, including after a reboot.

See docs/KILL_SWITCH_QUALIFICATION.md.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][switch]$ConfirmIsolatedVm,
    [string]$Lab = (Join-Path $PSScriptRoot '..\WfpRecoveryLab.exe'),
    [string]$Journal = 'C:\st-qualification\wfp-v3.journal',
    [string]$Report = 'C:\st-qualification\report.txt'
)

$ErrorActionPreference = 'Stop'

function Write-Report([string]$line) {
    Write-Host $line
    Add-Content -LiteralPath $Report -Value $line
}

if (-not $ConfirmIsolatedVm) {
    throw 'Refusing to run. Pass -ConfirmIsolatedVm only inside a disposable VM with a snapshot.'
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'This qualification must run elevated.'
}
if (-not (Test-Path -LiteralPath $Lab)) {
    throw "Lab harness not found: $Lab. Build it with -DST_ISOLATED_LAYERED_LAB."
}

New-Item -ItemType Directory -Force -Path (Split-Path -Parent $Journal) | Out-Null
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $Report) | Out-Null
Set-Content -LiteralPath $Report -Value "SecureTunnel global guard qualification $(Get-Date -Format o)"
Write-Report "lab=$((Get-FileHash -LiteralPath $Lab -Algorithm SHA256).Hash.ToLowerInvariant())"

# A journal must never be reused: it identifies one exact policy instance.
if (Test-Path -LiteralPath $Journal) {
    throw "Journal already exists at $Journal. Copy it out and remove it only after --recover has succeeded."
}

Write-Report '--- prepare journal'
& $Lab --prepare $Journal
if ($LASTEXITCODE -ne 0) { throw "prepare failed with exit code $LASTEXITCODE" }

$failures = 0
foreach ($mode in 'normal', 'crash', 'hang') {
    Write-Report "--- supervisor mode: $mode"
    & $Lab --isolated-vm-layered $Journal $mode
    $code = $LASTEXITCODE
    Write-Report "exit=$code"
    if ($code -ne 0) { $failures++ }
}

Write-Report '--- recovery'
& $Lab --recover $Journal
$recover = $LASTEXITCODE
Write-Report "exit=$recover"
if ($recover -ne 0) { $failures++ }

Write-Report '--- connectivity after recovery (expected: restored)'
$icmp = Test-Connection -ComputerName 1.1.1.1 -Count 2 -Quiet
$dns = $true
try { [void][System.Net.Dns]::GetHostAddresses('example.com') } catch { $dns = $false }
Write-Report "icmp=$icmp dns=$dns"
if (-not $icmp -or -not $dns) { $failures++ }

Write-Report "RESULT=$(if ($failures -eq 0) { 'OK' } else { "FAILED ($failures)" })"
if ($failures -ne 0) { exit 2 }
