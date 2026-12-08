# Access Reviews in Entra ID

## What Are Access Reviews?
- A feature that lets organizations efficiently manage:
  - Group memberships
  - Access to enterprise applications
  - Role assignments
- User access is reviewed regularly to ensure only the right people have continued access to resources.

---

## Why Are They Needed?
- Entra ID enables collaboration with internal and external users.
- Users can join groups, invite guests, connect to cloud apps, and work remotely from work or personal devices.
- Self-service features are convenient but make it harder to control permissions over time.
- Key questions access reviews help answer:
  - As new employees join, how do you ensure they have the access they need?
  - As people change teams or leave, how do you ensure their old access is removed?
- Failing to answer these leads to **excessive access rights**, which can cause:
  - Security compromises
  - Audit findings

### Permission Creep Example
- An employee moves between teams over ~20 years and keeps accumulating privileged permissions from each role.
- Eventually their role assignments are bloated with highly privileged access they no longer need.
- Regular access reviews prevent this accumulation.

### Proactive Approach
- Engage resource owners to regularly review who has access to their resources.

---

## How Access Reviews Are Configured
Components:
- **Role** being reviewed
- **Timing** (frequency and end date)
- **Reviewers**
- **Settings** (e.g., auto-apply results)

### Example: Security Administrator Role
- Timing: monthly, ending December 31
- Reviewer: the user's manager (manager review)
- Setting: **auto-apply results**
- Flow:
  1. Manager reviews access to the Security Administrator role every month.
  2. Manager approves or rejects continued access.
  3. Results are automatically applied - users may lose the role if rejected.
- **Access review administrators** can manage the access review itself.
- Outcome: a large reduction in **permission creep** over time.

---

## What Can Be Reviewed?

| Target | What Is Reviewed |
|---|---|
| **Entra ID roles** | Active and eligible assignments (e.g., Security Administrator) |
| **Applications** | Internal and external guest user access to applications |
| **Azure RBAC roles** | Active and eligible assignments (e.g., Virtual Machine Contributor) |
| **Teams and groups** | Membership and guests in groups and teams |

---

## Quick Review / Flashcard Candidates
- What is the main purpose of access reviews? -> Regularly verify that only the right people have continued access to groups, apps, and roles
- What problem do access reviews reduce? -> Permission creep / excessive access rights
- Name two risks of excessive access rights. -> Security compromises and audit findings
- What does the "auto apply results" setting do? -> Automatically applies reviewer decisions (e.g., removes access that was rejected)
- Who manages the access review itself? -> Access review administrators
- Who might act as a reviewer? -> Managers, resource owners
- Can access reviews cover Azure RBAC roles? -> Yes, active and eligible assignments
- Can access reviews cover guest users? -> Yes, guest access to applications and group/team membership
- Which Entra ID role example was used for a monthly review? -> Security Administrator