# NordGrid GmbH: User Access Review Procedure

| | |
|---|---|
| Owner | IAM team |
| Approver | CISO |
| Applies to | All accounts in the Microsoft Entra ID tenant (employees, external staff, guests, service and admin accounts) |
| Tooling | `Start-AccessReview.ps1` / `Complete-AccessReview.ps1` (this repository) |

> NordGrid GmbH is a fictional company used for this portfolio lab.

## 1. Why we review access

People change jobs, leave, and pick up access "just for this project". Over time accounts collect
access nobody approved for their current role. A regular access review (also called a
*recertification* or *attestation*) asks the person who is accountable, usually the manager, to confirm
every piece of access is still needed, and removes what is not.

The review also gives auditors evidence for these controls:

| Framework | Control |
|---|---|
| ISO/IEC 27001:2022 | A.5.15 Access control, A.5.18 Access rights (review at regular intervals), A.8.2 Privileged access rights |
| BSI IT-Grundschutz | ORP.4 Identity and access management (regular review of access rights) |
| NIS2 (Art. 21) | Access control policies and asset management |
| SOX (where relevant) | User access review for financially relevant systems (ERP) |

## 2. How often

| Scope | Frequency | Reviewer |
|---|---|---|
| Privileged roles (all Entra ID directory roles) | Quarterly | CISO |
| Department and application groups (`GRP-*`) | Every 6 months | Department manager |
| Guests, service accounts, accounts without an HR record | Every 6 months | IAM team |
| After a reorganisation or a security incident | Ad hoc | As above |

## 3. Roles

| Role | Responsibility |
|---|---|
| IAM team | Runs the campaign, sends the review files, chases open items, applies the removals, keeps the evidence |
| Reviewer (manager / CISO) | Decides **Keep** or **Remove** for every item, and justifies keeping anything the tool recommends removing |
| CISO | Reviews all privileged roles; approves exceptions; signs off the campaign |
| HR | Source of truth for who works here, in which department, and until when |

A reviewer must never review their own access. Privileged roles are always reviewed by the CISO,
not by the line manager.

## 4. Process

```
 1. Start        Start-AccessReview.ps1      read-only snapshot of the tenant + HR file
 2. Review       review-<reviewer>.csv       each reviewer fills in Decision / Justification / ReviewedBy
 3. Validate     Complete-AccessReview.ps1   rejects invalid or incomplete decisions
 4. Dry run      ... -WhatIf                 shows every change, changes nothing
 5. Remediate    ... (confirm)               removes group memberships / role assignments, disables accounts
 6. Evidence     evidence-report.html        before/after, who decided what, what was blocked
```

Deadline for reviewers: 10 working days. Items still open after the deadline are escalated to the
reviewer's manager. Access the reviewer has not confirmed by the second escalation is removed
(*revoke by default*).

## 5. What the tool flags

| Rule | Severity | Finding | Default recommendation |
|---|---|---|---|
| AR-001 | Critical | Leaver account still enabled (HR end date passed or status Terminated) | Remove all access, disable |
| AR-002 | High | Orphaned account: employee ID not in HR | Remove all access, disable |
| AR-003 | Medium | Unmanaged account: no employee ID | Review |
| AR-004 | Medium/High | Disabled account still holds groups or roles | Remove |
| AR-005 | High | Access drift: group not standard for the HR department | Remove |
| AR-006 | Low | Standard access for the department is missing | (provision via JML) |
| AR-007 | High | Segregation of duties conflict | Review (remove one side) |
| AR-008 | Critical/High | Admin role on a person's everyday account | Remove (move to a separate admin account) |
| AR-009 | Critical | Admin role without MFA | Review |
| AR-010 | Medium | No MFA method registered | Review |
| AR-011 | Medium | Two or more admin roles on one account | Review |
| AR-012 | High | More Global Administrators than the policy allows (4) | Tenant-level |
| AR-013 | Medium | No sign-in for 90 days, or never signed in after 14 days (needs Entra ID P1) | Review |
| AR-014 | Low/High | Guest account (High if it holds a role) | Review |
| AR-015 | Low | An approved exception has expired | Review |

## 6. Segregation of duties matrix

| ID | Conflict | Risk |
|---|---|---|
| SOD-01 | `GRP-App-HRIS` + `GRP-App-ERP` | One person could create a fictitious employee in HR and pay them through the ERP |
| SOD-02 | `GRP-App-VPN-Admin` + `GRP-App-ERP` | One person could change financial records and also hide their remote access trail |

A conflict is resolved by removing one side, or by a CISO-approved compensating control (for example,
a second person approves every payroll run) recorded as an exception.

## 7. Exceptions

An exception accepts a finding for a named account, for a fixed time. It must have a reason, an
approver and an end date (`config/review-policy.json` → `exceptions`). The tool shows active exceptions
as *accepted risk* and raises AR-015 when one expires, so nothing is accepted forever.

## 8. Safety guards during remediation

* **Emergency access (break-glass) accounts** are never changed by the tool, even if a reviewer
  chooses Remove. A change to them needs a manual CISO-approved change.
* **At least two enabled Global Administrators** always remain, so a review can never lock the
  company out of its own tenant.
* **-WhatIf first.** Every live run is previewed before anything changes, and each change asks for
  confirmation.
* Keeping something the tool recommends removing needs a written justification (at least 10 characters).

## 9. Evidence kept (retention: 3 years)

| File | Content |
|---|---|
| `review-<reviewer>.csv` | Every decision with reviewer, date and justification |
| `findings.csv`, `users.csv`, `review-report.html` | What was found at the start |
| `remediation-log.csv` | Every change: done, blocked (and why), failed |
| `evidence-report.html` | Before/after findings, decisions per reviewer, justified exceptions |
| `snapshot.json` | The exact state that was reviewed |

## 10. Known limitations

* Reviews are file-based (CSV). Microsoft Entra ID Governance has built-in access reviews, but they
  need an Entra ID P2 / Governance licence, which the lab tenant does not have.
* Sign-in activity (rule AR-013) needs Entra ID P1. Without it, stale accounts are not detected.
* Only groups whose names start with `GRP-` are reviewed; access granted directly inside
  applications is out of scope.
* Guests' MFA is handled in their home tenant, so the tool treats it as unknown.
* Directory roles are read as active assignments. PIM-eligible assignments are not covered.
