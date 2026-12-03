#Requires -Version 5.1
<#
.SYNOPSIS
    Starts an access review campaign for a Microsoft Entra ID tenant.

.DESCRIPTION
    Reads every user, their managed group memberships (GRP-*), their directory roles and their
    MFA methods, compares them with the HR system and the review policy, and writes a campaign
    folder with:
      - review-<reviewer>.csv  one file per reviewer, one row per access item, with a
                               recommendation (Keep / Review / Remove) and empty Decision columns
      - findings.csv           every finding with its rule and recommended fix
      - users.csv              every account with its risk rating
      - review-report.html     the same as a readable report
      - snapshot.json          the state that was reviewed (needed to complete the campaign)
    Reading is read-only: nothing in the tenant is changed. Complete the campaign with
    Complete-AccessReview.ps1 after the reviewers have filled in their decisions.

.EXAMPLE
    .\scripts\Start-AccessReview.ps1 -Simulate
    Runs against the sample tenant and sample HR file (no sign-in).
.EXAMPLE
    .\scripts\Start-AccessReview.ps1 -TenantId <tenant-id> -HrPath ..\hr_employees.csv
    Runs against a real tenant (read-only Graph permissions).
#>
[CmdletBinding()]
param(
    [string]$TenantId,
    [switch]$Simulate,
    [string]$SamplePath,
    [string]$HrPath,
    [string]$ConfigPath,
    [datetime]$AsOf,
    [string]$CampaignId,
    [string]$OutputFolder
)

$ErrorActionPreference = 'Stop'
$RepoRoot = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Import-Module (Join-Path $PSScriptRoot 'AccessReview.psm1') -Force

if (-not $ConfigPath)   { $ConfigPath = Join-Path $RepoRoot 'config\review-policy.json' }
if (-not $SamplePath)   { $SamplePath = Join-Path $RepoRoot 'data\sample-tenant.json' }
if (-not $HrPath)       { $HrPath = Join-Path $RepoRoot $(if ($Simulate) { 'data\sample-hr.csv' } else { 'data\lab-hr.csv' }) }
if (-not $OutputFolder) { $OutputFolder = Join-Path $RepoRoot 'reviews' }

$config = Get-ARConfig $ConfigPath
$hr = Import-ARHr $HrPath

if ($Simulate) {
    $snapshot = Get-Content -LiteralPath $SamplePath -Raw -Encoding UTF8 | ConvertFrom-Json
    $source = "Simulation ($(Split-Path -Leaf $SamplePath))"
    if (-not $PSBoundParameters.ContainsKey('AsOf')) { $AsOf = ConvertTo-ARDate $snapshot.snapshotDate }
}
else {
    if (-not $TenantId) { throw 'Use -TenantId <tenant-id> for a live review, or -Simulate for the sample tenant.' }
    Import-Module Microsoft.Graph.Authentication
    $scopes = 'User.Read.All', 'GroupMember.Read.All', 'RoleManagement.Read.Directory', 'UserAuthenticationMethod.Read.All', 'AuditLog.Read.All'
    Connect-MgGraph -TenantId $TenantId -Scopes $scopes -NoWelcome
    Write-Host "Connected to tenant $((Get-MgContext).TenantId) as $((Get-MgContext).Account) (read-only)" -ForegroundColor White
    $snapshot = Get-ARLiveSnapshot -Config $config
    $source = 'Live tenant (Microsoft Graph)'
    if (-not $PSBoundParameters.ContainsKey('AsOf')) { $AsOf = (Get-Date).ToUniversalTime() }
}
$AsOf = $AsOf.ToUniversalTime()
if (-not $CampaignId) { $CampaignId = 'AR-' + $AsOf.ToString('yyyy-MM-dd') + $(if ($Simulate) { '-sample' } else { '' }) }

$folder = Join-Path $OutputFolder $CampaignId
$assessment = Invoke-ARAssessment -Snapshot $snapshot -Hr $hr -Config $config -AsOf $AsOf -CampaignId $CampaignId
$out = Export-ARCampaign -Assessment $assessment -Folder $folder -CampaignId $CampaignId -Source $source
$snapshot | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $folder 'snapshot.json') -Encoding UTF8
[pscustomobject]@{
    campaignId = $CampaignId; source = $source; asOf = $AsOf.ToString('o'); simulate = [bool]$Simulate
    tenantId = $TenantId; hrPath = (Resolve-Path $HrPath).Path; configPath = (Resolve-Path $ConfigPath).Path
} | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $folder 'campaign.json') -Encoding UTF8

# Console summary
$colors = @{ Critical = 'Red'; High = 'DarkYellow'; Medium = 'Yellow'; Low = 'Cyan'; None = 'Green' }
Write-Host ''
Write-Host "Access review $CampaignId | $($assessment.TenantName) | as of $($AsOf.ToString('yyyy-MM-dd')) | $source" -ForegroundColor White
if (-not $assessment.SignInActivityAvailable) { Write-Host 'Sign-in activity not available (needs Entra ID P1): stale-account rule AR-013 skipped.' -ForegroundColor DarkGray }
Write-Host ('-' * 96)
Write-Host ('{0,-10}{1,6}  {2,-36}{3,-10}{4}' -f 'Rating', 'Score', 'Account', 'Enabled', 'Top finding')
foreach ($u in $assessment.Users) {
    $top = @($assessment.Findings | Where-Object { $_.UPN -eq $u.UPN })[0]
    $text = if ($top) { "$($top.RuleId) $($top.Rule)" } else { '' }
    $name = if ($u.DisplayName.Length -gt 35) { $u.DisplayName.Substring(0, 34) + '~' } else { $u.DisplayName }
    Write-Host ('{0,-10}{1,6}  {2,-36}{3,-10}{4}' -f $u.RiskRating, $u.RiskScore, $name, $u.Enabled, $text) -ForegroundColor $colors[$u.RiskRating]
}
foreach ($t in @($assessment.Findings | Where-Object { $_.DisplayName -eq '(tenant)' })) {
    Write-Host ('{0,-10}{1,6}  {2,-36}{3,-10}{4}' -f $t.Severity, '', '(tenant)', '', "$($t.RuleId) $($t.Rule)") -ForegroundColor $colors[$t.Severity]
}
Write-Host ('-' * 96)
foreach ($s in 'Critical', 'High', 'Medium', 'Low') {
    Write-Host ('  {0,-9}{1,3} finding(s)' -f $s, @($assessment.Findings | Where-Object Severity -eq $s).Count) -ForegroundColor $colors[$s]
}
$items = @($assessment.Items)
Write-Host ''
Write-Host ("Review package: {0} access items for {1} reviewers ({2} Remove, {3} Review, {4} Keep)" -f $items.Count,
    @($items | Group-Object Reviewer).Count, @($items | Where-Object Recommendation -eq 'Remove').Count,
    @($items | Where-Object Recommendation -eq 'Review').Count, @($items | Where-Object Recommendation -eq 'Keep').Count)
foreach ($f in $out.ReviewFiles) { Write-Host "  $f" }
Write-Host "Report:   $($out.Report)" -ForegroundColor Green
Write-Host ''
Write-Host "Next: reviewers fill in Decision (Keep/Remove), Justification and ReviewedBy, then run" -ForegroundColor DarkGray
Write-Host "  .\scripts\Complete-AccessReview.ps1 -CampaignFolder `"$folder`" -WhatIf" -ForegroundColor DarkGray
