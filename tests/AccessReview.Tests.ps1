#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }
# Offline tests: run with  Invoke-Pester .\tests  (no tenant or sign-in needed)

BeforeAll {
    $Root = Split-Path -Parent $PSScriptRoot
    Import-Module (Join-Path $Root 'scripts\AccessReview.psm1') -Force
    $Config = Get-ARConfig (Join-Path $Root 'config\review-policy.json')
    $Hr = Import-ARHr (Join-Path $Root 'data\sample-hr.csv')
    $SamplePath = Join-Path $Root 'data\sample-tenant.json'
    $AsOf = [datetime]::Parse('2026-12-01T09:00:00Z').ToUniversalTime()

    function Get-Snapshot { Get-Content -LiteralPath $SamplePath -Raw -Encoding UTF8 | ConvertFrom-Json }
    function Get-Assessment { param($Snapshot = (Get-Snapshot)) Invoke-ARAssessment -Snapshot $Snapshot -Hr $Hr -Config $Config -AsOf $AsOf -CampaignId 'test' }
    function Get-RuleUsers { param($Assessment, [string]$RuleId) @($Assessment.Findings | Where-Object RuleId -eq $RuleId | ForEach-Object { $_.UPN } | Select-Object -Unique) }
    function New-Row { param($ItemId, $Decision, $ReviewedBy = 'tester', $Justification = '', $Recommendation = 'Keep')
        $p = $ItemId -split '\|'
        [pscustomobject]@{ ItemId = $ItemId; UPN = $p[0]; User = $p[0]; AccessType = $p[1]; Access = $p[2]; Decision = $Decision; ReviewedBy = $ReviewedBy; Justification = $Justification; Recommendation = $Recommendation }
    }
    $A = Get-Assessment
}

Describe 'Rules fire on the planted issues' {
    It '<RuleId> flags <Upn>' -TestCases @(
        @{ RuleId = 'AR-001'; Upn = 'adele.vance@nordgrid.example' }
        @{ RuleId = 'AR-002'; Upn = 'tom.becker@nordgrid.example' }
        @{ RuleId = 'AR-003'; Upn = 'c.weber@nordgrid.example' }
        @{ RuleId = 'AR-004'; Upn = 'lee.gu@nordgrid.example' }
        @{ RuleId = 'AR-005'; Upn = 'megan.bowen@nordgrid.example' }
        @{ RuleId = 'AR-006'; Upn = 'pradeep.gupta@nordgrid.example' }
        @{ RuleId = 'AR-007'; Upn = 'grady.archie@nordgrid.example' }
        @{ RuleId = 'AR-008'; Upn = 'johanna.lorenz@nordgrid.example' }
        @{ RuleId = 'AR-009'; Upn = 'c.weber@nordgrid.example' }
        @{ RuleId = 'AR-010'; Upn = 'isaiah.langer@nordgrid.example' }
        @{ RuleId = 'AR-011'; Upn = 'johanna.lorenz@nordgrid.example' }
        @{ RuleId = 'AR-013'; Upn = 'isaiah.langer@nordgrid.example' }
        @{ RuleId = 'AR-014'; Upn = 'sam_contoso.example#EXT#@nordgrid.example' }
        @{ RuleId = 'AR-015'; Upn = 'svc-printscan@nordgrid.example' }
    ) {
        Get-RuleUsers $A $RuleId | Should -Contain $Upn
    }

    It 'AR-012 flags more than the allowed number of Global Administrators' {
        $t = @($A.Findings | Where-Object RuleId -eq 'AR-012')
        $t.Count | Should -Be 1
        $t[0].Detail | Should -Match '^5 enabled Global Administrators'
    }

    It 'AR-013 also flags an account that never signed in after the grace period' {
        @($A.Findings | Where-Object { $_.RuleId -eq 'AR-013' -and $_.UPN -like 'pradeep*' })[0].Detail | Should -Match 'Never signed in'
    }

    It 'every rule AR-001 to AR-015 fires at least once on the sample tenant' {
        $fired = @($A.Findings | ForEach-Object RuleId | Select-Object -Unique)
        foreach ($n in 1..15) { $fired | Should -Contain ('AR-{0:D3}' -f $n) }
    }
}

Describe 'Rules stay quiet when they should' {
    It 'a clean admin account with an active exception has no findings' {
        Get-RuleUsers $A 'AR-003' | Should -Not -Contain 'admin@nordgrid.example'
        @($A.Users | Where-Object UPN -eq 'admin@nordgrid.example')[0].RiskRating | Should -Be 'None'
    }
    It 'an active exception is listed as accepted risk' {
        @($A.Accepted | Where-Object { $_.UPN -eq 'admin@nordgrid.example' -and $_.RuleId -eq 'AR-003' }).Count | Should -Be 1
    }
    It 'break-glass accounts are never flagged as stale' {
        Get-RuleUsers $A 'AR-013' | Should -Not -Contain 'breakglass02@nordgrid.example'
    }
    It 'a disabled leaver is not reported as an enabled leaver' {
        Get-RuleUsers $A 'AR-001' | Should -Not -Contain 'lee.gu@nordgrid.example'
    }
    It 'guests are not reported as unmanaged or orphaned' {
        Get-RuleUsers $A 'AR-003' | Should -Not -Contain 'sam_contoso.example#EXT#@nordgrid.example'
        Get-RuleUsers $A 'AR-002' | Should -Not -Contain 'sam_contoso.example#EXT#@nordgrid.example'
    }
    It 'standard department access is not reported as drift' {
        @($A.Findings | Where-Object { $_.RuleId -eq 'AR-005' -and $_.UPN -like 'megan*' } | ForEach-Object Access) | Should -Not -Contain 'GRP-App-ERP'
    }
    It 'AR-013 is skipped when sign-in activity is not available (no Entra ID P1)' {
        $s = Get-Snapshot; $s.signInActivityAvailable = $false
        @((Get-Assessment $s).Findings | Where-Object RuleId -eq 'AR-013').Count | Should -Be 0
    }
    It 'unknown MFA (null) does not raise an MFA finding' {
        $s = Get-Snapshot
        ($s.users | Where-Object userPrincipalName -like 'isaiah*').mfaMethods = $null
        Get-RuleUsers (Get-Assessment $s) 'AR-010' | Should -Not -Contain 'isaiah.langer@nordgrid.example'
    }
}

Describe 'Review package' {
    It 'has one item per managed group, role and flagged account' { @($A.Items).Count | Should -Be 45 }
    It 'item IDs are unique' { @($A.Items | ForEach-Object ItemId | Select-Object -Unique).Count | Should -Be @($A.Items).Count }
    It 'routes <ItemId> to <Reviewer>' -TestCases @(
        @{ ItemId = 'alex.wilber@nordgrid.example|Role|User Administrator'; Reviewer = 'CISO' }
        @{ ItemId = 'megan.bowen@nordgrid.example|Group|GRP-App-CRM'; Reviewer = 'Finance manager' }
        @{ ItemId = 'lee.gu@nordgrid.example|Group|GRP-App-HRIS'; Reviewer = 'HR manager' }
        @{ ItemId = 'sam_contoso.example#EXT#@nordgrid.example|Group|GRP-App-CRM'; Reviewer = 'IAM team' }
    ) {
        @($A.Items | Where-Object ItemId -eq $ItemId)[0].Reviewer | Should -Be $Reviewer
    }
    It 'recommends <Recommendation> for <ItemId>' -TestCases @(
        @{ ItemId = 'adele.vance@nordgrid.example|Group|GRP-App-ERP'; Recommendation = 'Remove' }
        @{ ItemId = 'tom.becker@nordgrid.example|Account|Account enabled'; Recommendation = 'Remove' }
        @{ ItemId = 'grady.archie@nordgrid.example|Group|GRP-App-HRIS'; Recommendation = 'Remove' }
        @{ ItemId = 'grady.archie@nordgrid.example|Group|GRP-App-ERP'; Recommendation = 'Review' }
        @{ ItemId = 'admin@nordgrid.example|Role|Global Administrator'; Recommendation = 'Keep' }
    ) {
        @($A.Items | Where-Object ItemId -eq $ItemId)[0].Recommendation | Should -Be $Recommendation
    }
    It 'the users list shows MFA methods as text (regression: System.String[])' {
        @($A.Users | Where-Object UPN -like 'johanna*')[0].Mfa | Should -Be 'microsoftAuthenticator; fido2'
        @($A.Users | Where-Object UPN -like 'isaiah*')[0].Mfa | Should -Be 'none'
    }
}

Describe 'Decision validation' {
    It 'accepts valid decisions and lists undecided items as open' {
        $v = Test-ARDecisions -Rows @((New-Row 'a@x|Group|G1' 'Keep'), (New-Row 'b@x|Group|G1' ''))
        @($v.Decided).Count | Should -Be 1; @($v.Open).Count | Should -Be 1; @($v.Errors).Count | Should -Be 0
    }
    It 'rejects a decision that is not Keep or Remove' {
        (Test-ARDecisions -Rows @(New-Row 'a@x|Group|G1' 'Maybe')).Errors | Should -Match 'must be Keep or Remove'
    }
    It 'rejects a decision without a reviewer' {
        (Test-ARDecisions -Rows @(New-Row 'a@x|Group|G1' 'Keep' '')).Errors | Should -Match 'ReviewedBy is empty'
    }
    It 'rejects keeping a Remove recommendation without a justification' {
        (Test-ARDecisions -Rows @(New-Row 'a@x|Group|G1' 'Keep' 'tester' 'ok' 'Remove')).Errors | Should -Match 'without a justification'
    }
    It 'accepts keeping a Remove recommendation with a justification' {
        @((Test-ARDecisions -Rows @(New-Row 'a@x|Group|G1' 'Keep' 'tester' 'Needed for the payroll run' 'Remove')).Errors).Count | Should -Be 0
    }
    It 'rejects duplicate item IDs' {
        (Test-ARDecisions -Rows @((New-Row 'a@x|Group|G1' 'Keep'), (New-Row 'a@x|Group|G1' 'Remove'))).Errors | Should -Match 'more than once'
    }
}

Describe 'Remediation plan safety guards' {
    It 'never changes a protected break-glass account' {
        $p = @(Get-ARRemediationPlan -Decided @(New-Row 'breakglass02@nordgrid.example|Account|Account enabled' 'Remove') -Snapshot (Get-Snapshot) -Config $Config)
        $p[0].Status | Should -Be 'Blocked'
    }
    It 'keeps at least two enabled Global Administrators' {
        $s = Get-Snapshot
        foreach ($u in $s.users) { if ($u.userPrincipalName -notmatch '^(johanna.lorenz|admin)@') { $u.roles = @() } }
        $p = @(Get-ARRemediationPlan -Decided @(New-Row 'johanna.lorenz@nordgrid.example|Role|Global Administrator' 'Remove') -Snapshot $s -Config $Config)
        $p[0].Status | Should -Be 'Blocked'
        $p[0].Reason | Should -Match 'two enabled Global Administrators'
    }
    It 'counts earlier removals in the same plan towards the Global Administrator floor' {
        $s = Get-Snapshot
        foreach ($u in $s.users) { if ($u.userPrincipalName -notmatch '^(johanna\.lorenz|admin|c\.weber)@') { $u.roles = @() } }
        $rows = @((New-Row 'johanna.lorenz@nordgrid.example|Role|Global Administrator' 'Remove'), (New-Row 'c.weber@nordgrid.example|Role|Global Administrator' 'Remove'))
        $p = @(Get-ARRemediationPlan -Decided $rows -Snapshot $s -Config $Config)
        $p[0].Status | Should -Be 'Planned'
        $p[1].Status | Should -Be 'Blocked'
    }
    It 'reports NoChange when the access is already gone' {
        $p = @(Get-ARRemediationPlan -Decided @(New-Row 'megan.bowen@nordgrid.example|Group|GRP-Dept-HR' 'Remove') -Snapshot (Get-Snapshot) -Config $Config)
        $p[0].Status | Should -Be 'NoChange'
    }
    It 'ignores Keep decisions' {
        @(Get-ARRemediationPlan -Decided @(New-Row 'megan.bowen@nordgrid.example|Group|GRP-App-CRM' 'Keep') -Snapshot (Get-Snapshot) -Config $Config).Count | Should -Be 0
    }
    It 'maps actions to Graph object IDs' {
        $p = @(Get-ARRemediationPlan -Decided @((New-Row 'megan.bowen@nordgrid.example|Group|GRP-App-CRM' 'Remove'), (New-Row 'alex.wilber@nordgrid.example|Role|User Administrator' 'Remove')) -Snapshot (Get-Snapshot) -Config $Config)
        $p[0].Action | Should -Be 'Remove group membership'; $p[0].TargetId | Should -Be 'g-crm'; $p[0].UserId | Should -Be 'u-1001'
        $p[1].Action | Should -Be 'Remove role assignment'; $p[1].TargetId | Should -Be 'ra-alex-ua'
    }
}

Describe 'End to end with the sample decisions' {
    BeforeAll {
        $snap = Get-Snapshot
        $sample = @{}; foreach ($d in (Import-Csv (Join-Path $Root 'data\sample-decisions.csv'))) { $sample[$d.ItemId] = $d }
        $rows = foreach ($i in $A.Items) {
            $d = $sample[$i.ItemId]
            $r = $i.PSObject.Copy(); $r.Decision = $d.Decision; $r.Justification = $d.Justification; $r.ReviewedBy = $d.ReviewedBy; $r
        }
        $V = Test-ARDecisions -Rows @($rows)
        $Plan = @(Get-ARRemediationPlan -Decided $V.Decided -Snapshot $snap -Config $Config)
        Invoke-ARSimulatedRemediation -Plan $Plan -Snapshot $snap
        $After = Get-Assessment $snap
    }
    It 'the sample decisions cover every item and are valid' {
        @($V.Errors).Count | Should -Be 0; @($V.Open).Count | Should -Be 0
    }
    It 'makes 19 changes and blocks 1' {
        @($Plan | Where-Object Status -eq 'Done').Count | Should -Be 19
        @($Plan | Where-Object Status -eq 'Blocked').Count | Should -Be 1
    }
    It 'leaves no Critical findings' { @($After.Findings | Where-Object Severity -eq 'Critical').Count | Should -Be 0 }
    It 'resolves leavers, orphans, drift and the SoD conflict' {
        foreach ($r in 'AR-001', 'AR-002', 'AR-004', 'AR-005', 'AR-007', 'AR-012') { @($After.Findings | Where-Object RuleId -eq $r).Count | Should -Be 0 -Because $r }
    }
    It 'keeps the justified exception (Alex keeps User Administrator)' {
        Get-RuleUsers $After 'AR-008' | Should -Contain 'alex.wilber@nordgrid.example'
    }
}

Describe 'Live snapshot (Graph mocked)' {
    BeforeAll {
        Mock -ModuleName AccessReview Get-ARGraphAll {
            switch -Wildcard ($Uri) {
                '*organization*' { @(@{ displayName = 'Mock GmbH' }) }
                '*signInActivity*' { throw 'Neither tenant is B2C or tenant does not have premium license' }
                '*users?*' { @(
                    @{ id = 'u1'; displayName = 'No Roles'; userPrincipalName = 'noroles@mock.example'; userType = 'Member'; accountEnabled = $true; employeeId = '1002'; createdDateTime = '2026-01-01T00:00:00Z' },
                    @{ id = 'u2'; displayName = 'One Role'; userPrincipalName = 'onerole@mock.example'; userType = 'Member'; accountEnabled = $true; employeeId = $null; createdDateTime = '2026-01-01T00:00:00Z' }) }
                '*groups?*' { @(@{ id = 'g1'; displayName = 'GRP-AllStaff' }) }
                '*groups/g1/members*' { @(@{ id = 'u1' }) }
                '*roleAssignments*' { @(@{ id = 'ra1'; principalId = 'u2'; roleDefinition = @{ displayName = 'Global Administrator' } }) }
                '*authentication/methods*' { @(@{ '@odata.type' = '#microsoft.graph.passwordAuthenticationMethod' }) }
                default { @() }
            }
        }
        $Live = Get-ARLiveSnapshot -Config $Config
        $RoundTrip = $Live | ConvertTo-Json -Depth 8 | ConvertFrom-Json
    }
    It 'falls back when sign-in activity needs a licence' { $Live.signInActivityAvailable | Should -BeFalse }
    It 'saves empty and one-item lists as JSON arrays (regression: "roles": {})' {
        $json = $Live | ConvertTo-Json -Depth 8
        $json | Should -Not -Match '"roles":\s*\{\s*\}'
        $json | Should -Not -Match '"groups":\s*\{\s*\}'
        @($RoundTrip.users[0].roles).Count | Should -Be 0
        @($RoundTrip.users[0].groups) | Should -Be @('GRP-AllStaff')
        @($RoundTrip.users[1].roles)[0].name | Should -Be 'Global Administrator'
    }
    It 'gives the same findings before and after saving to snapshot.json' {
        $before = @((Get-Assessment $Live).Findings | ForEach-Object { "$($_.UPN)|$($_.RuleId)|$($_.Access)" } | Sort-Object)
        $after = @((Get-Assessment $RoundTrip).Findings | ForEach-Object { "$($_.UPN)|$($_.RuleId)|$($_.Access)" } | Sort-Object)
        $after | Should -Be $before
        $after | Should -Not -Contain 'noroles@mock.example|AR-009|'
        @($after | Where-Object { $_ -like 'noroles@*|AR-00[89]|*' }).Count | Should -Be 0
    }
    It 'ignores an empty role object from an older snapshot' {
        $s = Get-Snapshot
        ($s.users | Where-Object userPrincipalName -like 'isaiah*').roles = [pscustomobject]@{}
        Get-RuleUsers (Get-Assessment $s) 'AR-009' | Should -Not -Contain 'isaiah.langer@nordgrid.example'
    }
}

Describe 'Helpers' {
    It 'converts Graph method types' {
        ConvertTo-ARMethodType '#microsoft.graph.microsoftAuthenticatorAuthenticationMethod' | Should -Be 'microsoftAuthenticator'
        ConvertTo-ARMethodType '#microsoft.graph.fido2AuthenticationMethod' | Should -Be 'fido2'
    }
    It 'a password alone is not MFA' {
        Get-ARUserMfa ([pscustomobject]@{ mfaMethods = @('password') }) $Config | Should -BeNullOrEmpty
    }
    It 'matches account patterns' {
        Test-ARAccountMatch 'breakglass01@contoso.com' @('breakglass01@*') | Should -BeTrue
        Test-ARAccountMatch 'admin@contoso.com' @('breakglass01@*') | Should -BeFalse
    }
    It 'expected groups = baseline + department' {
        Get-ARExpectedGroups $Config 'Sales' | Should -Be @('GRP-AllStaff', 'GRP-Dept-Sales', 'GRP-App-CRM')
    }
}
