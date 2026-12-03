#Requires -Version 5.1
<#
    Access review engine for Microsoft Entra ID (NordGrid GmbH lab).
    - Rules AR-001..AR-015 that compare the directory with HR data and the review policy
    - Review package: one row per access item, routed to a reviewer, with a recommendation
    - Decision validation and a remediation plan with safety guards
    - Live collector (Microsoft Graph, read-only) and HTML reports
    Windows PowerShell 5.1 note: never wrap a Generic.List in @(); return .ToArray() instead.
#>

$script:Weights = @{ Critical = 40; High = 20; Medium = 10; Low = 3 }
$script:SeverityRank = @{ None = 0; Low = 1; Medium = 2; High = 3; Critical = 4 }

$script:Rules = [ordered]@{
    'AR-001' = @{ Title = 'Leaver account still enabled';                     Fix = 'Disable the account today and remove its access; check sign-ins after the leaving date.' }
    'AR-002' = @{ Title = 'Orphaned account (employee ID not in HR)';         Fix = 'Find the owner. If nobody claims it, disable it and delete it after the retention period.' }
    'AR-003' = @{ Title = 'Unmanaged account (no employee ID)';               Fix = 'Link it to an HR record, or document it as an approved exception with an owner and an end date.' }
    'AR-004' = @{ Title = 'Disabled account still holds access';              Fix = 'Remove group memberships and roles, so re-enabling the account does not restore access.' }
    'AR-005' = @{ Title = 'Access does not match HR department (drift)';      Fix = 'Remove the access left over from a previous role (mover), or document why it is needed.' }
    'AR-006' = @{ Title = 'Expected access missing';                          Fix = 'Provision the standard access for the department through the joiner-mover-leaver process.' }
    'AR-007' = @{ Title = 'Segregation of duties conflict';                   Fix = 'Remove one side of the conflict, or approve a documented compensating control.' }
    'AR-008' = @{ Title = 'Admin role on a daily (HR-linked) account';        Fix = 'Move the role to a separate cloud-only admin account, ideally activated just in time.' }
    'AR-009' = @{ Title = 'Admin role without MFA registered';                Fix = 'Register phishing-resistant MFA now, or remove the role until it is registered.' }
    'AR-010' = @{ Title = 'No MFA method registered';                         Fix = 'Ask the user to register Microsoft Authenticator; follow up through the help desk.' }
    'AR-011' = @{ Title = 'Admin role accumulation';                          Fix = 'Keep only the roles the person needs for their job; prefer the least privileged role.' }
    'AR-012' = @{ Title = 'Too many Global Administrators';                   Fix = 'Reduce Global Administrators (Microsoft recommends fewer than five) and use narrower roles.' }
    'AR-013' = @{ Title = 'Stale account';                                    Fix = 'Confirm with the manager whether the account is needed; disable it if not.' }
    'AR-014' = @{ Title = 'Guest account';                                    Fix = 'Confirm the sponsor and the business need; remove the guest when the project ends.' }
    'AR-015' = @{ Title = 'Approved exception has expired';                   Fix = 'Renew the exception with a new approval and end date, or fix the underlying finding.' }
}

#region Helpers ---------------------------------------------------------------------------

function ConvertTo-ARDate {
    param($Value)
    if ($null -eq $Value -or "$Value" -eq '') { return $null }
    if ($Value -is [datetime]) { return $Value.ToUniversalTime() }
    $styles = [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal
    [datetime]::Parse("$Value", [Globalization.CultureInfo]::InvariantCulture, $styles)
}

function Get-ARConfig {
    param([Parameter(Mandatory)][string]$Path)
    Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
}

function Import-ARHr {
    <# Returns a hashtable EmployeeId -> HR row #>
    param([Parameter(Mandatory)][string]$Path)
    $map = @{}
    foreach ($r in (Import-Csv -LiteralPath $Path)) { if ($r.EmployeeId) { $map["$($r.EmployeeId)"] = $r } }
    $map
}

function Test-ARAccountMatch {
    param([string]$Upn, [string[]]$Patterns)
    foreach ($p in $Patterns) { if ($p -and $Upn -like $p) { return $true } }
    $false
}

function Get-ARExpectedGroups {
    param($Config, [string]$Department)
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($g in $Config.baselineGroups) { $out.Add("$g") }
    if ($Department) {
        $prop = $Config.departmentGroups.PSObject.Properties | Where-Object { $_.Name -eq $Department }
        if ($prop) { foreach ($g in $prop.Value) { $out.Add("$g") } }
    }
    $out.ToArray()
}

function Test-ARHasDepartmentMapping {
    param($Config, [string]$Department)
    [bool]($Department -and ($Config.departmentGroups.PSObject.Properties | Where-Object { $_.Name -eq $Department }))
}

function Get-ARUserMfa {
    <# $null = unknown (e.g. guests: MFA is done in their home tenant); otherwise the MFA-capable method types #>
    param($User, $Config)
    if ($null -eq $User.mfaMethods) { return $null }
    $strong = @($Config.mfaMethodTypes)
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($m in $User.mfaMethods) { if ($strong -contains "$m") { $out.Add("$m") } }
    , $out.ToArray()
}

function New-ARFinding {
    param($User, [string]$RuleId, [string]$Severity, [string]$Detail, [string]$AccessType = '', [string]$Access = '')
    [pscustomobject]@{
        DisplayName    = if ($User) { "$($User.displayName)" } else { '(tenant)' }
        UPN            = if ($User) { "$($User.userPrincipalName)" } else { '' }
        RuleId         = $RuleId
        Severity       = $Severity
        Rule           = $script:Rules[$RuleId].Title
        Detail         = $Detail
        AccessType     = $AccessType
        Access         = $Access
        Recommendation = $script:Rules[$RuleId].Fix
    }
}

#endregion

#region Rules -------------------------------------------------------------------------------

function Get-ARUserFindings {
    <#
        Applies the user-level rules to one user. Returns findings (exceptions already applied)
        and the accepted risks that an active exception suppressed.
    #>
    param(
        [Parameter(Mandatory)]$User,
        [Parameter(Mandatory)][hashtable]$Hr,
        [Parameter(Mandatory)]$Config,
        [Parameter(Mandatory)][datetime]$AsOf,
        [bool]$SignInAvailable = $true
    )
    $f = New-Object System.Collections.Generic.List[object]
    $accepted = New-Object System.Collections.Generic.List[object]

    $upn       = "$($User.userPrincipalName)"
    $enabled   = [bool]$User.accountEnabled
    $isGuest   = "$($User.userType)" -eq 'Guest'
    $empId     = "$($User.employeeId)"
    $hrRow     = if ($empId -and $Hr.ContainsKey($empId)) { $Hr[$empId] } else { $null }
    $hrEnd     = if ($hrRow) { ConvertTo-ARDate $hrRow.EndDate } else { $null }
    $hrLeft    = [bool]($hrRow -and ("$($hrRow.Status)" -eq 'Terminated' -or ($hrEnd -and $hrEnd -lt $AsOf)))
    $hrActive  = [bool]($hrRow -and -not $hrLeft)
    $prefix    = "$($Config.managedGroupPrefix)"
    $groups    = @($User.groups | Where-Object { $_ })
    $managed   = @($groups | Where-Object { "$_" -like "$prefix*" })
    $roles     = @($User.roles | Where-Object { $_ -and "$($_.name)" } | ForEach-Object { "$($_.name)" })
    $mfa       = Get-ARUserMfa $User $Config
    $protected = Test-ARAccountMatch $upn @($Config.protectedAccounts)

    # AR-001 leaver still enabled
    if ($enabled -and $hrLeft) {
        $why = if ("$($hrRow.Status)" -eq 'Terminated') { "HR status is Terminated" } else { "HR end date was $($hrEnd.ToString('yyyy-MM-dd'))" }
        $f.Add((New-ARFinding $User 'AR-001' 'Critical' "$why, but the account is enabled" 'Account' 'Account enabled'))
    }
    # AR-002 orphaned
    if ($enabled -and -not $isGuest -and $empId -and -not $hrRow) {
        $f.Add((New-ARFinding $User 'AR-002' 'High' "Employee ID $empId does not exist in the HR system" 'Account' 'Account enabled'))
    }
    # AR-003 unmanaged
    if ($enabled -and -not $isGuest -and -not $empId) {
        $f.Add((New-ARFinding $User 'AR-003' 'Medium' 'No employee ID: the account is not linked to a person in HR' 'Account' 'Account enabled'))
    }
    # AR-004 disabled but still has access
    if (-not $enabled -and ($managed.Count -or $roles.Count)) {
        $sev = if ($roles.Count) { 'High' } else { 'Medium' }
        foreach ($g in $managed) { $f.Add((New-ARFinding $User 'AR-004' $sev "Disabled account is still a member of $g" 'Group' $g)) }
        foreach ($r in $roles)   { $f.Add((New-ARFinding $User 'AR-004' $sev "Disabled account still holds the role $r" 'Role' $r)) }
    }
    if ($enabled -and $hrActive) {
        $dept = "$($hrRow.Department)"
        if (Test-ARHasDepartmentMapping $Config $dept) {
            $expected = @(Get-ARExpectedGroups $Config $dept)
            # AR-005 drift
            foreach ($g in $managed) {
                if ($expected -notcontains $g) { $f.Add((New-ARFinding $User 'AR-005' 'High' "$g is not standard access for $dept" 'Group' $g)) }
            }
            # AR-006 missing expected
            foreach ($g in $expected) {
                if ($managed -notcontains $g) { $f.Add((New-ARFinding $User 'AR-006' 'Low' "$g is standard access for $dept but is missing" '' '')) }
            }
        }
    }
    if ($enabled) {
        # AR-007 segregation of duties
        foreach ($rule in @($Config.sodRules)) {
            $need = @($rule.groups)
            $has = @($need | Where-Object { $groups -contains $_ })
            if ($need.Count -and $has.Count -eq $need.Count) {
                foreach ($g in $need) { $f.Add((New-ARFinding $User 'AR-007' 'High' "$($rule.id) $($rule.name): $($rule.reason)" 'Group' $g)) }
            }
        }
        # AR-008 admin role on a daily account
        if ($empId -and -not $isGuest) {
            foreach ($r in $roles) {
                $sev = if (@($Config.criticalRoles) -contains $r) { 'Critical' } else { 'High' }
                $f.Add((New-ARFinding $User 'AR-008' $sev "$r is assigned to the person's everyday account" 'Role' $r))
            }
        }
        # AR-009 / AR-010 MFA
        if ($null -ne $mfa -and $mfa.Count -eq 0) {
            if ($roles.Count) {
                foreach ($r in $roles) { $f.Add((New-ARFinding $User 'AR-009' 'Critical' "Holds $r but has no MFA method registered" 'Role' $r)) }
            }
            elseif (-not $isGuest) {
                $f.Add((New-ARFinding $User 'AR-010' 'Medium' 'Only a password: no MFA method registered' 'Account' 'Account enabled'))
            }
        }
        # AR-011 role accumulation
        if ($roles.Count -ge 2) {
            foreach ($r in $roles) { $f.Add((New-ARFinding $User 'AR-011' 'Medium' "$($roles.Count) admin roles: $($roles -join ', ')" 'Role' $r)) }
        }
        # AR-013 stale (needs sign-in activity, Entra ID P1)
        if ($SignInAvailable -and -not $protected) {
            $created = ConvertTo-ARDate $User.createdDateTime
            $last    = ConvertTo-ARDate $User.lastSignInDateTime
            if ($last) {
                $days = [int][math]::Floor(($AsOf - $last).TotalDays)
                if ($days -gt [int]$Config.staleAfterDays) {
                    $f.Add((New-ARFinding $User 'AR-013' 'Medium' "Last sign-in $($last.ToString('yyyy-MM-dd')) ($days days ago)" 'Account' 'Account enabled'))
                }
            }
            elseif ($created -and ($AsOf - $created).TotalDays -gt [int]$Config.newAccountGraceDays) {
                $f.Add((New-ARFinding $User 'AR-013' 'Medium' "Never signed in since it was created on $($created.ToString('yyyy-MM-dd'))" 'Account' 'Account enabled'))
            }
        }
        # AR-014 guest
        if ($isGuest) {
            $sev = if ($roles.Count) { 'High' } else { 'Low' }
            $what = if ($managed.Count -or $roles.Count) { "Guest with access to $((@($managed) + @($roles)) -join ', ')" } else { 'Guest account' }
            $f.Add((New-ARFinding $User 'AR-014' $sev $what 'Account' 'Account enabled'))
        }
    }

    # Exceptions: an active exception suppresses a finding; an expired one adds AR-015
    $out = New-Object System.Collections.Generic.List[object]
    $expiredNoted = @{}
    foreach ($finding in $f) {
        $suppressed = $false
        foreach ($ex in @($Config.exceptions)) {
            if (-not (Test-ARAccountMatch $upn @("$($ex.account)"))) { continue }
            if (@($ex.rules) -notcontains $finding.RuleId) { continue }
            $exp = ConvertTo-ARDate $ex.expires
            if ($exp -and $exp -ge $AsOf) {
                $suppressed = $true
                $accepted.Add([pscustomobject]@{ DisplayName = $finding.DisplayName; UPN = $upn; RuleId = $finding.RuleId; Rule = $finding.Rule; Reason = "$($ex.reason)"; ApprovedBy = "$($ex.approvedBy)"; Expires = $exp.ToString('yyyy-MM-dd') })
            }
            elseif (-not $expiredNoted.ContainsKey($finding.RuleId)) {
                $expiredNoted[$finding.RuleId] = $true
                $out.Add((New-ARFinding $User 'AR-015' 'Low' "Exception for $($finding.RuleId) ('$($ex.reason)', approved by $($ex.approvedBy)) expired on $($exp.ToString('yyyy-MM-dd'))" 'Account' 'Account enabled'))
            }
        }
        if (-not $suppressed) { $out.Add($finding) }
    }
    [pscustomobject]@{ Findings = $out.ToArray(); Accepted = $accepted.ToArray() }
}

function Get-ARTenantFindings {
    param([Parameter(Mandatory)]$Users, [Parameter(Mandatory)]$Config)
    $out = New-Object System.Collections.Generic.List[object]
    $gas = @($Users | Where-Object { $_.accountEnabled -and (@($_.roles | ForEach-Object { "$($_.name)" }) -contains 'Global Administrator') })
    if ($gas.Count -gt [int]$Config.maxGlobalAdmins) {
        $names = ($gas | ForEach-Object { "$($_.displayName)" }) -join ', '
        $out.Add((New-ARFinding $null 'AR-012' 'High' "$($gas.Count) enabled Global Administrators (policy maximum $($Config.maxGlobalAdmins)): $names"))
    }
    $out.ToArray()
}

#endregion

#region Assessment and review package ---------------------------------------------------------

function Get-ARReviewer {
    param($User, [hashtable]$Hr, $Config, [string]$AccessType)
    $r = $Config.reviewers
    if ($AccessType -eq 'Role') { return "$($r.Privileged)" }
    $empId = "$($User.employeeId)"
    $dept = if ($empId -and $Hr.ContainsKey($empId)) { "$($Hr[$empId].Department)" } else { "$($User.department)" }
    $prop = $r.PSObject.Properties | Where-Object { $_.Name -eq $dept -and $dept }
    if ($prop) { "$($prop.Value)" } else { "$($r.Unassigned)" }
}

function Invoke-ARAssessment {
    <#
        Assesses a snapshot ({ tenantName, snapshotDate, signInActivityAvailable, groups[], users[] }).
        Returns Users (rated), Findings, Accepted (exceptions) and Items (the review package rows).
    #>
    param(
        [Parameter(Mandatory)]$Snapshot,
        [Parameter(Mandatory)][hashtable]$Hr,
        [Parameter(Mandatory)]$Config,
        [Parameter(Mandatory)][datetime]$AsOf,
        [string]$CampaignId = 'campaign'
    )
    $signIn = [bool]$Snapshot.signInActivityAvailable
    $allFindings = New-Object System.Collections.Generic.List[object]
    $allAccepted = New-Object System.Collections.Generic.List[object]
    $userRows = New-Object System.Collections.Generic.List[object]
    $items = New-Object System.Collections.Generic.List[object]
    $prefix = "$($Config.managedGroupPrefix)"

    foreach ($u in @($Snapshot.users)) {
        $res = Get-ARUserFindings -User $u -Hr $Hr -Config $Config -AsOf $AsOf -SignInAvailable $signIn
        foreach ($x in $res.Findings) { $allFindings.Add($x) }
        foreach ($x in $res.Accepted) { $allAccepted.Add($x) }
        $uf = @($res.Findings)

        $rating = 'None'; $score = 0
        foreach ($x in $uf) {
            $score += $script:Weights[$x.Severity]
            if ($script:SeverityRank[$x.Severity] -gt $script:SeverityRank[$rating]) { $rating = $x.Severity }
        }
        $empId = "$($u.employeeId)"
        $hrRow = if ($empId -and $Hr.ContainsKey($empId)) { $Hr[$empId] } else { $null }
        $mfaList = Get-ARUserMfa $u $Config
        $userRows.Add([pscustomobject]@{
            DisplayName = "$($u.displayName)"; UPN = "$($u.userPrincipalName)"; Type = "$($u.userType)"
            Enabled = if ($u.accountEnabled) { 'Yes' } else { 'No' }
            EmployeeId = $empId; HrDepartment = if ($hrRow) { "$($hrRow.Department)" } else { '' }
            HrStatus = if ($hrRow) { "$($hrRow.Status)" } elseif ($empId) { 'Not in HR' } else { '' }
            Groups = (@($u.groups | Where-Object { "$_" -like "$prefix*" }) -join '; ')
            Roles = (@($u.roles | ForEach-Object { "$($_.name)" }) -join '; ')
            Mfa = if ($null -eq $mfaList) { 'unknown' } elseif ($mfaList.Count) { $mfaList -join '; ' } else { 'none' }
            LastSignIn = if ($u.lastSignInDateTime) { (ConvertTo-ARDate $u.lastSignInDateTime).ToString('yyyy-MM-dd') } else { '' }
            Findings = $uf.Count; RiskScore = $score; RiskRating = $rating
        })

        # Review items: every managed group and role, plus the account itself when an account-level rule fired
        $itemDefs = New-Object System.Collections.Generic.List[object]
        foreach ($g in @($u.groups | Where-Object { "$_" -like "$prefix*" })) { $itemDefs.Add(@('Group', "$g")) }
        foreach ($r in @($u.roles | Where-Object { $_ -and "$($_.name)" })) { $itemDefs.Add(@('Role', "$($r.name)")) }
        if (@($uf | Where-Object { $_.AccessType -eq 'Account' }).Count) { $itemDefs.Add(@('Account', 'Account enabled')) }

        # A leaver or orphaned account loses all of its access, not only the sign-in
        $accountGone = @($uf | Where-Object { @('AR-001', 'AR-002') -contains $_.RuleId })
        foreach ($d in $itemDefs) {
            $type = $d[0]; $access = $d[1]
            $hits = @($uf | Where-Object { $_.AccessType -eq $type -and $_.Access -eq $access })
            if ($accountGone.Count -and $type -ne 'Account') { $hits = @($hits) + @($accountGone) }
            $removeRules = @('AR-001', 'AR-002', 'AR-004', 'AR-005', 'AR-008')
            $rec = if (@($hits | Where-Object { $removeRules -contains $_.RuleId }).Count) { 'Remove' }
                   elseif ($hits.Count) { 'Review' } else { 'Keep' }
            $items.Add([pscustomobject]@{
                CampaignId     = $CampaignId
                ItemId         = "$($u.userPrincipalName)|$type|$access"
                Reviewer       = Get-ARReviewer $u $Hr $Config $type
                User           = "$($u.displayName)"
                UPN            = "$($u.userPrincipalName)"
                HrDepartment   = if ($hrRow) { "$($hrRow.Department)" } else { '' }
                AccessType     = $type
                Access         = $access
                Flags          = (@($hits | ForEach-Object { $_.RuleId } | Select-Object -Unique) -join ' ')
                WhyFlagged     = (@($hits | ForEach-Object { $_.Detail } | Select-Object -Unique) -join ' | ')
                Recommendation = $rec
                Decision       = ''
                Justification  = ''
                ReviewedBy     = ''
                ReviewedOn     = ''
            })
        }
    }
    foreach ($x in (Get-ARTenantFindings -Users @($Snapshot.users) -Config $Config)) { $allFindings.Add($x) }

    $rank = $script:SeverityRank
    [pscustomobject]@{
        TenantName = "$($Snapshot.tenantName)"
        AsOf       = $AsOf
        SignInActivityAvailable = $signIn
        Users      = @($userRows.ToArray() | Sort-Object @{ Expression = { $rank[$_.RiskRating] }; Descending = $true }, @{ Expression = 'RiskScore'; Descending = $true }, DisplayName)
        Findings   = @($allFindings.ToArray() | Sort-Object @{ Expression = { $rank[$_.Severity] }; Descending = $true }, DisplayName, RuleId)
        Accepted   = $allAccepted.ToArray()
        Items      = $items.ToArray()
    }
}

#endregion

#region Decisions and remediation -------------------------------------------------------------

function Test-ARDecisions {
    <#
        Validates completed review rows. Returns Errors (must be fixed), Open (undecided items) and Decided.
        Rules: Decision is Keep or Remove; ReviewedBy is required; keeping an item recommended for
        removal needs a justification of at least 10 characters; item IDs must be unique.
    #>
    param([Parameter(Mandatory)]$Rows)
    $errors = New-Object System.Collections.Generic.List[string]
    $open = New-Object System.Collections.Generic.List[object]
    $decided = New-Object System.Collections.Generic.List[object]
    $seen = @{}
    foreach ($r in @($Rows)) {
        $id = "$($r.ItemId)"
        if ($seen.ContainsKey($id)) { $errors.Add("$id is listed more than once"); continue }
        $seen[$id] = $true
        $d = "$($r.Decision)".Trim()
        if (-not $d) { $open.Add($r); continue }
        if (@('Keep', 'Remove') -notcontains $d) { $errors.Add("${id}: Decision must be Keep or Remove (found '$d')"); continue }
        if (-not "$($r.ReviewedBy)".Trim()) { $errors.Add("${id}: ReviewedBy is empty"); continue }
        if ($d -eq 'Keep' -and "$($r.Recommendation)" -eq 'Remove' -and "$($r.Justification)".Trim().Length -lt 10) {
            $errors.Add("${id}: kept against a Remove recommendation without a justification"); continue
        }
        $decided.Add($r)
    }
    [pscustomobject]@{ Errors = $errors.ToArray(); Open = $open.ToArray(); Decided = $decided.ToArray() }
}

function Get-ARRemediationPlan {
    <#
        Turns Remove decisions into actions against the snapshot: remove a group membership,
        remove a role assignment, or disable the account. Safety guards:
        - protected accounts (break-glass) are never changed
        - at least two enabled Global Administrators always remain
    #>
    param([Parameter(Mandatory)]$Decided, [Parameter(Mandatory)]$Snapshot, [Parameter(Mandatory)]$Config)
    $plan = New-Object System.Collections.Generic.List[object]
    $usersByUpn = @{}; foreach ($u in @($Snapshot.users)) { $usersByUpn["$($u.userPrincipalName)".ToLowerInvariant()] = $u }
    $groupsByName = @{}; foreach ($g in @($Snapshot.groups)) { $groupsByName["$($g.displayName)"] = $g }

    $gaHolders = @{}
    foreach ($u in @($Snapshot.users)) {
        if ($u.accountEnabled -and (@($u.roles | ForEach-Object { "$($_.name)" }) -contains 'Global Administrator')) { $gaHolders["$($u.userPrincipalName)".ToLowerInvariant()] = $true }
    }

    foreach ($r in @($Decided | Where-Object { "$($_.Decision)".Trim() -eq 'Remove' })) {
        $upn = "$($r.UPN)"; $key = $upn.ToLowerInvariant()
        $u = $usersByUpn[$key]
        $row = [ordered]@{ ItemId = "$($r.ItemId)"; User = "$($r.User)"; UPN = $upn; Action = ''; Target = "$($r.Access)"; Status = 'Planned'; Reason = ''; UserId = ''; TargetId = ''; ReviewedBy = "$($r.ReviewedBy)" }
        $row.Action = switch ("$($r.AccessType)") { 'Group' { 'Remove group membership' } 'Role' { 'Remove role assignment' } 'Account' { 'Disable account' } default { 'Unknown' } }

        if (-not $u) { $row.Status = 'NoChange'; $row.Reason = 'User no longer exists' }
        elseif (Test-ARAccountMatch $upn @($Config.protectedAccounts)) { $row.Status = 'Blocked'; $row.Reason = 'Protected emergency access account: change it manually with CISO approval' }
        else {
            $row.UserId = "$($u.id)"
            switch ("$($r.AccessType)") {
                'Group' {
                    $g = $groupsByName["$($r.Access)"]
                    if (-not $g) { $row.Status = 'NoChange'; $row.Reason = 'Group not found' }
                    elseif (@($u.groups) -notcontains "$($r.Access)") { $row.Status = 'NoChange'; $row.Reason = 'Already removed' }
                    else { $row.TargetId = "$($g.id)" }
                }
                'Role' {
                    $ra = @($u.roles | Where-Object { "$($_.name)" -eq "$($r.Access)" })[0]
                    if (-not $ra) { $row.Status = 'NoChange'; $row.Reason = 'Role already removed' }
                    elseif ("$($r.Access)" -eq 'Global Administrator' -and $gaHolders.ContainsKey($key) -and $gaHolders.Count -le 2) {
                        $row.Status = 'Blocked'; $row.Reason = 'At least two enabled Global Administrators must remain'
                    }
                    else {
                        $row.TargetId = "$($ra.assignmentId)"
                        if ("$($r.Access)" -eq 'Global Administrator') { $gaHolders.Remove($key) }
                    }
                }
                'Account' {
                    if (-not $u.accountEnabled) { $row.Status = 'NoChange'; $row.Reason = 'Already disabled' }
                    elseif ($gaHolders.ContainsKey($key) -and $gaHolders.Count -le 2) { $row.Status = 'Blocked'; $row.Reason = 'At least two enabled Global Administrators must remain' }
                    else { if ($gaHolders.ContainsKey($key)) { $gaHolders.Remove($key) } }
                }
                default { $row.Status = 'Blocked'; $row.Reason = "Unknown access type '$($r.AccessType)'" }
            }
        }
        $plan.Add([pscustomobject]$row)
    }
    $plan.ToArray()
}

function Invoke-ARSimulatedRemediation {
    <# Applies planned actions to the in-memory snapshot (simulation mode). #>
    param([Parameter(Mandatory)]$Plan, [Parameter(Mandatory)]$Snapshot)
    $usersById = @{}; foreach ($u in @($Snapshot.users)) { $usersById["$($u.id)"] = $u }
    foreach ($a in @($Plan | Where-Object { $_.Status -eq 'Planned' })) {
        $u = $usersById[$a.UserId]
        switch ($a.Action) {
            'Remove group membership' { $u.groups = @($u.groups | Where-Object { "$_" -ne $a.Target }) }
            'Remove role assignment'  { $u.roles = @($u.roles | Where-Object { "$($_.name)" -ne $a.Target }) }
            'Disable account'         { $u.accountEnabled = $false }
        }
        $a.Status = 'Done'
    }
}

#endregion

#region Live collector (Microsoft Graph, read-only) ----------------------------------------------

function Get-ARGraphAll {
    param([string]$Uri)
    $items = New-Object System.Collections.Generic.List[object]
    while ($Uri) {
        $r = Invoke-MgGraphRequest -Method GET -Uri $Uri
        foreach ($v in $r.value) { if ($v) { $items.Add($v) } }
        $Uri = $r['@odata.nextLink']
    }
    $items.ToArray()
}

function ConvertTo-ARMethodType {
    param([string]$ODataType)
    ($ODataType -replace '^#microsoft\.graph\.', '') -replace 'AuthenticationMethod$', ''
}

function Get-ARLiveSnapshot {
    <#
        Reads users, managed groups, directory role assignments and authentication methods.
        Sign-in activity is read only if the tenant has Entra ID P1/P2; otherwise rule AR-013 is skipped.
    #>
    param([Parameter(Mandatory)]$Config)
    $org = @(Get-ARGraphAll 'v1.0/organization?$select=displayName')[0]
    $base = 'id,displayName,userPrincipalName,userType,accountEnabled,employeeId,department,jobTitle,createdDateTime'

    $signIn = $true
    try { $raw = @(Get-ARGraphAll "v1.0/users?`$select=$base,signInActivity&`$top=999") }
    catch {
        Write-Verbose "Sign-in activity not available: $($_.Exception.Message)"
        $signIn = $false
        $raw = @(Get-ARGraphAll "v1.0/users?`$select=$base&`$top=999")
    }

    $prefix = "$($Config.managedGroupPrefix)"
    $groups = @(Get-ARGraphAll "v1.0/groups?`$filter=startswith(displayName,'$prefix')&`$select=id,displayName")
    $membership = @{}
    foreach ($g in $groups) {
        foreach ($m in @(Get-ARGraphAll "v1.0/groups/$($g.id)/members?`$select=id")) {
            $k = "$($m.id)"
            if (-not $membership.ContainsKey($k)) { $membership[$k] = New-Object System.Collections.Generic.List[string] }
            $membership[$k].Add("$($g.displayName)")
        }
    }
    $roles = @{}
    foreach ($ra in @(Get-ARGraphAll 'v1.0/roleManagement/directory/roleAssignments?$expand=roleDefinition($select=displayName)')) {
        $k = "$($ra.principalId)"
        if (-not $roles.ContainsKey($k)) { $roles[$k] = New-Object System.Collections.Generic.List[object] }
        $roles[$k].Add([pscustomobject]@{ name = "$($ra.roleDefinition.displayName)"; assignmentId = "$($ra.id)" })
    }

    $users = New-Object System.Collections.Generic.List[object]
    foreach ($u in $raw) {
        $id = "$($u.id)"
        $mfa = $null
        if ("$($u.userType)" -ne 'Guest') {
            try {
                $list = New-Object System.Collections.Generic.List[string]
                foreach ($m in @(Get-ARGraphAll "v1.0/users/$id/authentication/methods")) { $list.Add((ConvertTo-ARMethodType "$($m['@odata.type'])")) }
                $mfa = $list.ToArray()
            }
            catch { Write-Verbose "Could not read methods for $($u.userPrincipalName): $($_.Exception.Message)" }
        }
        $last = $null
        if ($signIn -and $u.signInActivity) {
            $cands = @($u.signInActivity.lastSignInDateTime, $u.signInActivity.lastNonInteractiveSignInDateTime) | Where-Object { $_ } | ForEach-Object { ConvertTo-ARDate $_ }
            if ($cands) { $last = ($cands | Sort-Object -Descending)[0].ToString('o') }
        }
        $users.Add([pscustomobject]@{
            id = $id; displayName = "$($u.displayName)"; userPrincipalName = "$($u.userPrincipalName)"
            userType = "$($u.userType)"; accountEnabled = [bool]$u.accountEnabled
            employeeId = if ($u.employeeId) { "$($u.employeeId)" } else { $null }
            department = $u.department; jobTitle = $u.jobTitle
            createdDateTime = $u.createdDateTime; lastSignInDateTime = $last
            mfaMethods = $mfa
            # @(...) keeps empty and one-item lists as arrays, so they are saved as [] in snapshot.json, not {} (PS 5.1)
            groups = @(if ($membership.ContainsKey($id)) { foreach ($x in $membership[$id]) { $x } })
            roles = @(if ($roles.ContainsKey($id)) { foreach ($x in $roles[$id]) { $x } })
        })
    }
    [pscustomobject]@{
        tenantName = "$($org.displayName)"
        snapshotDate = (Get-Date).ToUniversalTime().ToString('o')
        signInActivityAvailable = $signIn
        groups = @($groups | ForEach-Object { [pscustomobject]@{ id = "$($_.id)"; displayName = "$($_.displayName)" } })
        users = $users.ToArray()
    }
}

#endregion

#region Reports -------------------------------------------------------------------------------

function ConvertTo-ARHtmlTable {
    param($Rows, [string[]]$Columns, [string]$BadgeColumn)
    $enc = { param($v) [System.Net.WebUtility]::HtmlEncode("$v") }
    if (-not @($Rows | Where-Object { $_ }).Count) { return '<p>None.</p>' }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('<table><thead><tr>')
    foreach ($c in $Columns) { [void]$sb.Append("<th>$(& $enc $c)</th>") }
    [void]$sb.Append('</tr></thead><tbody>')
    foreach ($r in @($Rows)) {
        [void]$sb.Append('<tr>')
        foreach ($c in $Columns) {
            $v = $r.$c
            if ($c -eq $BadgeColumn -and $v) { [void]$sb.Append("<td><span class=""b $(& $enc $v)"">$(& $enc $v)</span></td>") }
            else { [void]$sb.Append("<td>$(& $enc $v)</td>") }
        }
        [void]$sb.Append('</tr>')
    }
    [void]$sb.Append('</tbody></table>')
    $sb.ToString()
}

$script:Css = @'
body{font-family:Segoe UI,Arial,sans-serif;margin:0;background:#f4f6f9;color:#1f2933}
header{background:#1f4e79;color:#fff;padding:22px 32px}header h1{margin:0;font-size:24px}header p{margin:6px 0 0;opacity:.85}
main{padding:20px 32px}h2{color:#1f4e79;margin-top:28px}
.cards{display:flex;gap:12px;flex-wrap:wrap}.card{background:#fff;border-radius:6px;padding:14px 18px;min-width:140px;box-shadow:0 1px 2px rgba(0,0,0,.08)}
.card b{display:block;font-size:26px}.card span{font-size:13px;color:#52606d}
table{border-collapse:collapse;width:100%;background:#fff;font-size:13px;margin-top:8px}
th{background:#1f4e79;color:#fff;text-align:left;padding:7px 8px}td{padding:6px 8px;border-bottom:1px solid #e4e7eb;vertical-align:top}
tr:nth-child(even) td{background:#f8f9fb}.b{padding:2px 8px;border-radius:10px;font-size:12px;font-weight:600;color:#fff;white-space:nowrap}
.Critical{background:#b71c1c}.High{background:#e65100}.Medium{background:#c79100}.Low{background:#4a6fa5}.None{background:#2e7d32}
.Remove{background:#b71c1c}.Review{background:#c79100}.Keep{background:#2e7d32}.Done{background:#2e7d32}.Blocked{background:#b71c1c}.NoChange{background:#7b8794}.Planned{background:#4a6fa5}
.note{font-size:13px;color:#52606d}
'@

function Export-ARCampaign {
    <# Writes the review package (one CSV per reviewer), findings, inventory and an HTML report. #>
    param([Parameter(Mandatory)]$Assessment, [Parameter(Mandatory)][string]$Folder, [string]$CampaignId, [string]$Source)
    $Folder = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Folder)
    New-Item -ItemType Directory -Force -Path $Folder -WhatIf:$false | Out-Null
    $files = New-Object System.Collections.Generic.List[string]
    foreach ($grp in ($Assessment.Items | Group-Object Reviewer)) {
        $safe = ($grp.Name -replace '[^A-Za-z0-9]+', '-').Trim('-').ToLowerInvariant()
        $p = Join-Path $Folder "review-$safe.csv"
        $grp.Group | Export-Csv -LiteralPath $p -NoTypeInformation -Encoding UTF8 -WhatIf:$false
        $files.Add($p)
    }
    $Assessment.Findings | Export-Csv -LiteralPath (Join-Path $Folder 'findings.csv') -NoTypeInformation -Encoding UTF8 -WhatIf:$false
    $Assessment.Users | Export-Csv -LiteralPath (Join-Path $Folder 'users.csv') -NoTypeInformation -Encoding UTF8 -WhatIf:$false

    $f = @($Assessment.Findings)
    $count = { param($s) @($f | Where-Object { $_.Severity -eq $s }).Count }
    $items = @($Assessment.Items)
    $workload = $items | Group-Object Reviewer | ForEach-Object {
        [pscustomobject]@{ Reviewer = $_.Name; Items = $_.Count
            Remove = @($_.Group | Where-Object Recommendation -eq 'Remove').Count
            Review = @($_.Group | Where-Object Recommendation -eq 'Review').Count
            Keep   = @($_.Group | Where-Object Recommendation -eq 'Keep').Count }
    }
    $signNote = if ($Assessment.SignInActivityAvailable) { '' } else { '<p class="note">Sign-in activity is not available in this tenant (needs Entra ID P1), so stale-account rule AR-013 was skipped.</p>' }
    $flagged = @($items | Where-Object { $_.Recommendation -ne 'Keep' })
    $html = @"
<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Access review $CampaignId</title><style>$script:Css</style></head><body>
<header><h1>Access review: $([System.Net.WebUtility]::HtmlEncode($CampaignId))</h1><p>$([System.Net.WebUtility]::HtmlEncode($Assessment.TenantName)) &middot; as of $($Assessment.AsOf.ToString('yyyy-MM-dd HH:mm')) UTC &middot; source: $([System.Net.WebUtility]::HtmlEncode($Source))</p></header><main>
<div class="cards">
<div class="card"><b>$(@($Assessment.Users).Count)</b><span>accounts reviewed</span></div>
<div class="card"><b>$($items.Count)</b><span>access items to certify</span></div>
<div class="card"><b>$(@($items | Where-Object Recommendation -eq 'Remove').Count)</b><span>recommended for removal</span></div>
<div class="card"><b>$(& $count 'Critical')</b><span>Critical findings</span></div>
<div class="card"><b>$(& $count 'High')</b><span>High findings</span></div>
<div class="card"><b>$(& $count 'Medium')</b><span>Medium findings</span></div>
<div class="card"><b>$(& $count 'Low')</b><span>Low findings</span></div>
</div>$signNote
<h2>Accounts, highest risk first</h2>
$(ConvertTo-ARHtmlTable $Assessment.Users @('DisplayName','RiskRating','RiskScore','Enabled','HrDepartment','HrStatus','Groups','Roles','Mfa','LastSignIn') 'RiskRating')
<h2>Findings</h2>
$(ConvertTo-ARHtmlTable $f @('Severity','DisplayName','RuleId','Rule','Detail','Recommendation') 'Severity')
<h2>Items needing a decision (Remove or Review)</h2>
$(ConvertTo-ARHtmlTable $flagged @('Reviewer','User','AccessType','Access','Recommendation','Flags','WhyFlagged') 'Recommendation')
<h2>Reviewer workload</h2>
$(ConvertTo-ARHtmlTable $workload @('Reviewer','Items','Remove','Review','Keep'))
<h2>Accepted risks (approved exceptions)</h2>
$(ConvertTo-ARHtmlTable $Assessment.Accepted @('DisplayName','RuleId','Rule','Reason','ApprovedBy','Expires'))
</main></body></html>
"@
    $report = Join-Path $Folder 'review-report.html'
    [IO.File]::WriteAllText($report, $html, (New-Object System.Text.UTF8Encoding($true)))
    [pscustomobject]@{ ReviewFiles = $files.ToArray(); Report = $report }
}

function Export-AREvidence {
    <# Final audit evidence: decisions, actions taken, and the re-assessment after remediation. #>
    param([Parameter(Mandatory)][string]$Folder, [string]$CampaignId, $Validation, $Plan, $Before, $After, [string]$Mode)
    $Folder = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Folder)
    $Plan | Export-Csv -LiteralPath (Join-Path $Folder 'remediation-log.csv') -NoTypeInformation -Encoding UTF8 -WhatIf:$false
    $decided = @($Validation.Decided)
    $sum = {
        param($a) if (-not $a) { return 'not re-assessed' }
        $x = @($a.Findings); "$(@($x | Where-Object Severity -eq 'Critical').Count) Critical, $(@($x | Where-Object Severity -eq 'High').Count) High, $(@($x | Where-Object Severity -eq 'Medium').Count) Medium, $(@($x | Where-Object Severity -eq 'Low').Count) Low"
    }
    $byReviewer = $decided | Group-Object ReviewedBy | ForEach-Object {
        [pscustomobject]@{ ReviewedBy = $_.Name; Decisions = $_.Count; Keep = @($_.Group | Where-Object Decision -eq 'Keep').Count; Remove = @($_.Group | Where-Object Decision -eq 'Remove').Count }
    }
    $keptAgainst = @($decided | Where-Object { $_.Decision -eq 'Keep' -and $_.Recommendation -eq 'Remove' })
    $html = @"
<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Access review evidence $CampaignId</title><style>$script:Css</style></head><body>
<header><h1>Access review evidence: $([System.Net.WebUtility]::HtmlEncode($CampaignId))</h1><p>Completed $((Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm')) UTC &middot; mode: $([System.Net.WebUtility]::HtmlEncode($Mode))</p></header><main>
<div class="cards">
<div class="card"><b>$($decided.Count)</b><span>items decided</span></div>
<div class="card"><b>$(@($Validation.Open).Count)</b><span>items still open</span></div>
<div class="card"><b>$(@($Plan | Where-Object Status -eq 'Done').Count)</b><span>changes made</span></div>
<div class="card"><b>$(@($Plan | Where-Object Status -eq 'Blocked').Count)</b><span>changes blocked by guards</span></div>
</div>
<h2>Findings before and after</h2>
<table><tr><th>Before review</th><td>$(& $sum $Before)</td></tr><tr><th>After remediation</th><td>$(& $sum $After)</td></tr></table>
<h2>Decisions by reviewer</h2>
$(ConvertTo-ARHtmlTable $byReviewer @('ReviewedBy','Decisions','Keep','Remove'))
<h2>Actions</h2>
$(ConvertTo-ARHtmlTable $Plan @('Status','User','Action','Target','ReviewedBy','Reason') 'Status')
<h2>Kept against a Remove recommendation (justified)</h2>
$(ConvertTo-ARHtmlTable $keptAgainst @('User','AccessType','Access','ReviewedBy','Justification'))
</main></body></html>
"@
    $p = Join-Path $Folder 'evidence-report.html'
    [IO.File]::WriteAllText($p, $html, (New-Object System.Text.UTF8Encoding($true)))
    $p
}

#endregion

Export-ModuleMember -Function ConvertTo-ARDate, Get-ARConfig, Import-ARHr, Get-ARUserFindings, Get-ARTenantFindings,
    Invoke-ARAssessment, Test-ARDecisions, Get-ARRemediationPlan, Invoke-ARSimulatedRemediation, Get-ARLiveSnapshot,
    Export-ARCampaign, Export-AREvidence, ConvertTo-ARMethodType, Get-ARUserMfa, Test-ARAccountMatch, Get-ARExpectedGroups, Get-ARReviewer
