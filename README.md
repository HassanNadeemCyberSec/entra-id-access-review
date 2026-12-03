# Entra ID Access Review (Recertification)

[![Tests](https://github.com/HassanNadeemCyberSec/entra-id-access-review/actions/workflows/tests.yml/badge.svg)](https://github.com/HassanNadeemCyberSec/entra-id-access-review/actions/workflows/tests.yml)

Runs a complete **user access review** for a Microsoft Entra ID tenant, the control auditors ask for
under ISO 27001 A.5.18, BSI IT-Grundschutz ORP.4 and SOX: *"Does everyone still need the access they have?"*

1. **Start:** reads every account, its `GRP-*` group memberships, its admin roles and its MFA methods,
   compares them with the **HR file** and the **review policy**, and flags what is wrong (15 rules).
2. **Review:** writes **one CSV per reviewer** (department managers, CISO for admin roles, IAM team for
   guests and service accounts). Each row is one piece of access with a recommendation: Keep, Review or Remove.
3. **Complete:** validates the decisions, removes what reviewers decided to remove (with `-WhatIf` first
   and safety guards), and writes **audit evidence**: who decided what, what changed, and the findings before and after.

It works on the **free Entra ID tier**. Microsoft's built-in access reviews need an Entra ID P2 /
Governance licence; this project does the same job with Microsoft Graph and PowerShell.

Built for **NordGrid GmbH**, the fictional German energy-grid company in my lab tenant. It reuses the
HR file and groups from [Project 1 (JML automation)](https://github.com/HassanNadeemCyberSec/entra-id-jml-automation):
JML gives people the right access when they join, move or leave; this review **catches what JML missed**.

![Review report](screenshots/01-review-report.png)

## What it flags

All thresholds, groups, reviewers and exceptions are in [`config/review-policy.json`](config/review-policy.json).
The full procedure (frequency, roles, SoD matrix, evidence) is in **[docs/review-process.md](docs/review-process.md)**.

| Rule | Severity | Finding |
|---|---|---|
| AR-001 | Critical | Leaver account still enabled (HR end date passed or Terminated) |
| AR-002 | High | Orphaned account: employee ID not in HR |
| AR-003 | Medium | Unmanaged account: no employee ID |
| AR-004 | Medium / High | Disabled account still holds groups or roles |
| AR-005 | High | Access drift: group is not standard for the person's HR department (mover) |
| AR-006 | Low | Standard access for the department is missing |
| AR-007 | High | Segregation of duties conflict (e.g. HRIS + ERP) |
| AR-008 | Critical / High | Admin role on a person's everyday account |
| AR-009 | Critical | Admin role without MFA |
| AR-010 | Medium | No MFA method registered |
| AR-011 | Medium | Two or more admin roles on one account |
| AR-012 | High | More Global Administrators than policy allows |
| AR-013 | Medium | Stale: no sign-in for 90 days, or never signed in (needs Entra ID P1) |
| AR-014 | Low / High | Guest account |
| AR-015 | Low | Approved exception has expired |

## Try it without a tenant

`data/sample-tenant.json` holds 15 NordGrid accounts with planted problems (a leaver who is still
enabled, a mover who kept Sales access, an SoD conflict, a consultant with Global Administrator and no MFA,
and more), and `data/sample-decisions.csv` holds the sample reviewers' answers.

```powershell
# 1. Start the campaign: findings + one review file per reviewer
.\scripts\Start-AccessReview.ps1 -Simulate

# 2. Preview what the reviewers' decisions would change
.\scripts\Complete-AccessReview.ps1 -CampaignFolder .\reviews\AR-2026-12-01-sample -SampleDecisionsPath .\data\sample-decisions.csv -WhatIf

# 3. Apply them to the simulated tenant and write the evidence
.\scripts\Complete-AccessReview.ps1 -CampaignFolder .\reviews\AR-2026-12-01-sample
```

Result: **28 findings before** (4 Critical, 8 High), **8 after** (0 Critical). 19 changes are made and
1 is blocked: a reviewer chose to disable an emergency access account, and the tool refused.

![Evidence report](screenshots/02-evidence-report.png)

## Run it against a real tenant

```powershell
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
.\scripts\Start-AccessReview.ps1 -TenantId <tenant-id>                    # read-only
# reviewers fill in Decision / Justification / ReviewedBy in reviews\AR-<date>\review-*.csv
.\scripts\Complete-AccessReview.ps1 -CampaignFolder .\reviews\AR-<date> -WhatIf
.\scripts\Complete-AccessReview.ps1 -CampaignFolder .\reviews\AR-<date>   # asks before each change
```

| Step | Microsoft Graph permissions (delegated) |
|---|---|
| Start (read-only) | `User.Read.All`, `GroupMember.Read.All`, `RoleManagement.Read.Directory`, `UserAuthenticationMethod.Read.All`, `AuditLog.Read.All` |
| Complete (changes) | adds `GroupMember.ReadWrite.All`, `RoleManagement.ReadWrite.Directory`, `User.EnableDisableAccount.All` |

The HR file defaults to `data/lab-hr.csv` (the same fictional HR export as Project 1); use `-HrPath` for another one.

## Lab results: NordGrid GmbH (live run, 3 December 2026)

I ran a full campaign against my lab tenant: 9 accounts and 24 access items, on the free tier, so AR-013 was skipped.

| | Finding | Decision | Result |
|---|---|---|---|
| Critical | The personal Microsoft account I created the tenant with still held **Global Administrator**. It is not linked to HR and its MFA is not visible to the tenant (AR-009, AR-003). | **Remove** the role. Admin work is done with a separate cloud admin account; a break-glass account covers emergencies. | Role removed. The two-Global-Administrator guard checked that two remained. |
| High | **Megan Bowen** is in Finance groups, but HR lists her in Sales (AR-005). This was left over from the Project 1 mover test, after the HR file was reset. | **Remove** `GRP-Dept-Finance` and `GRP-App-ERP`. | Both memberships removed. |
| Medium | Five test users have no MFA method registered (AR-010). | **Keep**, with justification: they have never signed in, and MFA is registered at first sign-in. | Still listed, as accepted. |

**Findings: 1 Critical and 2 High before, 0 Critical and 0 High after.** Every decision, its reviewer and its
justification are kept in the campaign folder. The evidence report below has the personal account redacted.

![Live evidence report](screenshots/03-live-evidence.png)

<details><summary>Live review report (start of the campaign)</summary>

![Live review report](screenshots/04-live-review-report.png)

</details>

**Bug found by the live run:** in Windows PowerShell 5.1, users without admin roles were saved to
`snapshot.json` as `"roles": {}` instead of `[]`. When the file was read back, each of them seemed to hold one
unnamed role, so the "before" count in the evidence showed 6 Critical instead of 1. The `-WhatIf` preview
caught it before anything changed; the plan itself was correct, because it reads the tenant fresh. Fixed in
the snapshot code and in the rules, with regression tests that mock Microsoft Graph and compare findings
before and after the JSON round trip.
Campaign output goes to `reviews/`, which is excluded from Git because it contains tenant data.

## Safety guards

* **Read first, change later.** Starting a campaign never changes anything.
* **Decisions are validated.** Only Keep or Remove; a reviewer name is required; keeping something the
  tool recommends removing needs a written justification. Open items stop the run.
* **Break-glass accounts are never touched**, whatever the reviewer chose.
* **At least two enabled Global Administrators always remain**, so a review cannot lock the tenant out.
* **`-WhatIf`** shows every change; without it, PowerShell asks for confirmation before each one.

## How it is built

| File | Purpose |
|---|---|
| `scripts/AccessReview.psm1` | Rules, scoring, review package, decision validation, remediation plan, Graph reads, reports |
| `scripts/Start-AccessReview.ps1` | Starts a campaign (snapshot, findings, review files, HTML report) |
| `scripts/Complete-AccessReview.ps1` | Validates decisions, remediates, writes the evidence |
| `config/review-policy.json` | Department groups, SoD rules, critical roles, thresholds, reviewers, exceptions |
| `tests/AccessReview.Tests.ps1` | 62 Pester tests (each rule fires and stays quiet, routing, validation, guards, Graph reads with mocks, end to end) |

```powershell
Invoke-Pester .\tests
```

The tests and a full simulated campaign run on every push (GitHub Actions, Windows PowerShell 5.1).

## Limitations

* Review files are CSVs, not a web portal. In a company they would be sent by email or Teams, or the
  process would move to Entra ID Governance access reviews (P2).
* Stale-account detection needs Entra ID P1 sign-in data; on the free tier rule AR-013 is skipped.
* Only `GRP-*` groups and directory roles are reviewed, not permissions inside applications or PIM-eligible roles.

## Portfolio

| # | Project |
|---|---|
| 1 | [Joiner-Mover-Leaver automation](https://github.com/HassanNadeemCyberSec/entra-id-jml-automation) |
| 2 | [Conditional Access framework](https://github.com/HassanNadeemCyberSec/entra-id-conditional-access-framework) |
| 3 | **Access review (this project)** |
| 4 | [Non-human identity inventory](https://github.com/HassanNadeemCyberSec/entra-id-nonhuman-identity-inventory) |
