#Requires -Version 5.1
<#
.SYNOPSIS
    Completes an access review campaign: validates the decisions, removes the access that
    reviewers decided to remove, and writes the audit evidence.

.DESCRIPTION
    1. Reads the review-*.csv files in the campaign folder.
    2. Validates every decision: Keep or Remove, a reviewer name, and a justification when an item
       recommended for removal is kept. Stops if anything is invalid, or if items are still open
       (unless -AllowIncomplete).
    3. Plans the changes with safety guards: emergency access accounts are never changed and at
       least two Global Administrators always remain.
    4. Applies the changes (simulation: to the saved snapshot; live: through Microsoft Graph).
       -WhatIf shows the plan without changing anything.
    5. Re-assesses and writes remediation-log.csv and evidence-report.html (before/after).

.EXAMPLE
    .\scripts\Complete-AccessReview.ps1 -CampaignFolder .\reviews\AR-2026-12-01-sample -SampleDecisionsPath .\data\sample-decisions.csv
    Simulation: fills in the sample reviewers' decisions and completes the sample campaign.
.EXAMPLE
    .\scripts\Complete-AccessReview.ps1 -CampaignFolder .\reviews\AR-2026-12-04 -TenantId <tenant-id> -WhatIf
    Live: shows exactly what would be removed, without changing anything.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)][string]$CampaignFolder,
    [string]$TenantId,
    [string]$SampleDecisionsPath,
    [switch]$AllowIncomplete
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'AccessReview.psm1') -Force

$CampaignFolder = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($CampaignFolder)
$campaignFile = Join-Path $CampaignFolder 'campaign.json'
if (-not (Test-Path -LiteralPath $campaignFile)) { throw "Not a campaign folder (campaign.json missing): $CampaignFolder" }
$campaign = Get-Content -LiteralPath $campaignFile -Raw | ConvertFrom-Json
$config = Get-ARConfig $campaign.configPath
$hr = Import-ARHr $campaign.hrPath
$simulate = [bool]$campaign.simulate
$asOf = ConvertTo-ARDate $campaign.asOf
$reviewFiles = @(Get-ChildItem -LiteralPath $CampaignFolder -Filter 'review-*.csv' | Sort-Object Name)
if (-not $reviewFiles.Count) { throw "No review-*.csv files in $CampaignFolder" }

# Optional: merge the sample reviewers' decisions into the review files (simulation demo)
if ($SampleDecisionsPath) {
    $sample = @{}
    foreach ($d in (Import-Csv -LiteralPath $SampleDecisionsPath)) { $sample["$($d.ItemId)"] = $d }
    foreach ($file in $reviewFiles) {
        $rows = @(Import-Csv -LiteralPath $file.FullName)
        foreach ($r in $rows) {
            if ($sample.ContainsKey("$($r.ItemId)")) {
                $d = $sample["$($r.ItemId)"]
                $r.Decision = $d.Decision; $r.Justification = $d.Justification; $r.ReviewedBy = $d.ReviewedBy; $r.ReviewedOn = $d.ReviewedOn
            }
        }
        $rows | Export-Csv -LiteralPath $file.FullName -NoTypeInformation -Encoding UTF8 -WhatIf:$false
    }
    Write-Host "Sample decisions merged from $(Split-Path -Leaf $SampleDecisionsPath)" -ForegroundColor DarkGray
}

$rows = New-Object System.Collections.Generic.List[object]
foreach ($file in $reviewFiles) { foreach ($r in (Import-Csv -LiteralPath $file.FullName)) { $rows.Add($r) } }
$validation = Test-ARDecisions -Rows $rows.ToArray()

Write-Host ''
Write-Host "Completing access review $($campaign.campaignId) ($(if ($simulate) { 'simulation' } else { 'live tenant' }))" -ForegroundColor White
Write-Host ("  {0} items: {1} decided, {2} open, {3} invalid" -f $rows.Count, @($validation.Decided).Count, @($validation.Open).Count, @($validation.Errors).Count)
if (@($validation.Errors).Count) {
    foreach ($e in $validation.Errors) { Write-Host "  INVALID  $e" -ForegroundColor Red }
    Write-Host 'Fix the review files and run again. Nothing was changed.' -ForegroundColor Red
    exit 1
}
if (@($validation.Open).Count -and -not $AllowIncomplete) {
    foreach ($o in $validation.Open) { Write-Host "  OPEN     $($o.Reviewer): $($o.User) / $($o.Access)" -ForegroundColor Yellow }
    Write-Host 'Some items have no decision yet. Ask the reviewers to finish, or use -AllowIncomplete. Nothing was changed.' -ForegroundColor Yellow
    exit 1
}

# Current state to act on
$reviewedSnapshot = Get-Content -LiteralPath (Join-Path $CampaignFolder 'snapshot.json') -Raw -Encoding UTF8 | ConvertFrom-Json
if ($simulate) {
    $current = Get-Content -LiteralPath (Join-Path $CampaignFolder 'snapshot.json') -Raw -Encoding UTF8 | ConvertFrom-Json
}
else {
    if (-not $TenantId) { $TenantId = $campaign.tenantId }
    Import-Module Microsoft.Graph.Authentication
    $scopes = 'User.Read.All', 'GroupMember.ReadWrite.All', 'RoleManagement.ReadWrite.Directory', 'User.EnableDisableAccount.All', 'UserAuthenticationMethod.Read.All', 'AuditLog.Read.All'
    Connect-MgGraph -TenantId $TenantId -Scopes $scopes -NoWelcome
    Write-Host "Connected to tenant $((Get-MgContext).TenantId) as $((Get-MgContext).Account)" -ForegroundColor White
    $current = Get-ARLiveSnapshot -Config $config
}

$plan = @(Get-ARRemediationPlan -Decided $validation.Decided -Snapshot $current -Config $config)
foreach ($a in $plan) { $a | Add-Member -NotePropertyName Detail -NotePropertyValue '' -Force }

if ($simulate) {
    if ($PSCmdlet.ShouldProcess("$(@($plan | Where-Object Status -eq 'Planned').Count) changes in the simulated tenant", 'Apply review decisions')) {
        Invoke-ARSimulatedRemediation -Plan $plan -Snapshot $current
        $current | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $CampaignFolder 'snapshot-after.json') -Encoding UTF8
    }
}
else {
    foreach ($a in @($plan | Where-Object Status -eq 'Planned')) {
        if (-not $PSCmdlet.ShouldProcess("$($a.User): $($a.Target)", $a.Action)) { continue }
        try {
            switch ($a.Action) {
                'Remove group membership' { Invoke-MgGraphRequest -Method DELETE -Uri "v1.0/groups/$($a.TargetId)/members/$($a.UserId)/`$ref" | Out-Null }
                'Remove role assignment'  { Invoke-MgGraphRequest -Method DELETE -Uri "v1.0/roleManagement/directory/roleAssignments/$($a.TargetId)" | Out-Null }
                'Disable account'         { Invoke-MgGraphRequest -Method PATCH -Uri "v1.0/users/$($a.UserId)" -Body @{ accountEnabled = $false } | Out-Null }
            }
            $a.Status = 'Done'
        }
        catch { $a.Status = 'Failed'; $a.Detail = $_.Exception.Message }
    }
}

# Console summary
$colors = @{ Done = 'Green'; Planned = 'Cyan'; Blocked = 'Red'; NoChange = 'DarkGray'; Failed = 'Red' }
Write-Host ''
foreach ($a in $plan) {
    $name = if ($a.User.Length -gt 29) { $a.User.Substring(0, 28) + '~' } else { $a.User }
    $line = '  {0,-9}{1,-26}{2,-30}{3}' -f $a.Status, $a.Action, $name, $a.Target
    if ($a.Reason) { $line += "  ($($a.Reason))" }
    if ($a.Detail) { $line += "  $($a.Detail)" }
    Write-Host $line -ForegroundColor $colors[$a.Status]
}
if (-not $plan.Count) { Write-Host '  No Remove decisions: nothing to change.' }

# Evidence
$before = Invoke-ARAssessment -Snapshot $reviewedSnapshot -Hr $hr -Config $config -AsOf $asOf -CampaignId $campaign.campaignId
$after = $null
if (@($plan | Where-Object Status -eq 'Done').Count) {
    if ($simulate) { $after = Invoke-ARAssessment -Snapshot $current -Hr $hr -Config $config -AsOf $asOf -CampaignId $campaign.campaignId }
    else { $after = Invoke-ARAssessment -Snapshot (Get-ARLiveSnapshot -Config $config) -Hr $hr -Config $config -AsOf (Get-Date).ToUniversalTime() -CampaignId $campaign.campaignId }
}
$mode = if ($simulate) { 'Simulation' } else { 'Live tenant' }
if ($WhatIfPreference) { $mode += ' (WhatIf: nothing changed)' }
$evidence = Export-AREvidence -Folder $CampaignFolder -CampaignId $campaign.campaignId -Validation $validation -Plan $plan -Before $before -After $after -Mode $mode

Write-Host ''
$c = { param($a, $s) @($a.Findings | Where-Object Severity -eq $s).Count }
Write-Host ("Findings before: {0} Critical, {1} High, {2} Medium, {3} Low" -f (& $c $before 'Critical'), (& $c $before 'High'), (& $c $before 'Medium'), (& $c $before 'Low'))
if ($after) { Write-Host ("Findings after:  {0} Critical, {1} High, {2} Medium, {3} Low" -f (& $c $after 'Critical'), (& $c $after 'High'), (& $c $after 'Medium'), (& $c $after 'Low')) -ForegroundColor Green }
Write-Host "Log:      $(Join-Path $CampaignFolder 'remediation-log.csv')"
Write-Host "Evidence: $evidence" -ForegroundColor Green
if (@($plan | Where-Object Status -eq 'Failed').Count) { exit 2 }
