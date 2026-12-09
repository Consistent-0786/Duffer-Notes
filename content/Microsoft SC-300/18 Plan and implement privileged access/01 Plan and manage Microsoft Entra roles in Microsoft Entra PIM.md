# Privileged Identity Management (PIM)

## What Is PIM?
- A service in Entra ID that lets you **manage, control, and monitor** access to important resources, typically privileged identities.
- Covers resources in:
  - Entra ID
  - Azure
  - Other Microsoft online services (e.g., Microsoft 365, Intune)

---

## The Problem PIM Solves
- Example: Alice authenticates with username and password and holds highly privileged roles (e.g., Global Administrator, Security Administrator for Sentinel).
- If a threat actor compromises her credentials (phishing, brute forcing, keylogging), they inherit those standing privileged roles.
- MFA helps, but PIM adds protection so the attacker cannot simply use the privileged roles.

![[Pasted image 20261209192921.png]]

---

## Key PIM Capabilities

| Capability                               | Description                                                                                                      |
| ---------------------------------------- | ---------------------------------------------------------------------------------------------------------------- |
| **Just-in-time (JIT) privileged access** | Users do not hold privileged roles permanently; they must request activation, and someone may need to approve it |
| **Time-bound access**                    | Assign roles with start and end dates (e.g., Global Admin for 3 hours only)                                      |
| **Approval required**                    | Role activation can require approval (e.g., from a manager)                                                      |
| **MFA on activation**                    | Require MFA before a role can be activated                                                                       |
| **Justification required**               | Users must explain why they need the role                                                                        |
| **Notifications**                        | Alerts when privileged roles are activated                                                                       |
| **Access reviews**                       | Confirm users still need their roles                                                                             |
| **Audit history**                        | Download history of role activations/assignments for internal or external users                                  |
| **Last Global Admin protection**         | PIM prevents removal of the last active Global Administrator or privileged role assignment                       |

### Break Glass Account Example
- A break glass (emergency) account should almost never be used.
- A notification when it is activated is critical - unexpected use may indicate it has been compromised.

---

## Example Workflow
1. Alice requests the **Security Administrator** role via PIM.
2. The head of cyber defense approves the request.
3. Alice gets the role for **2 hours** to perform privileged tasks in Sentinel.
4. After 2 hours, the role is automatically removed.

---

## Key Considerations

### Just-in-Time Access
- Reduces exposure to security risk by granting elevated privileges only when needed.
- Minimizes **standing admin rights**, which are dangerous if an identity is compromised.

### Approval Workflows
- Ensure privileged access is granted only after appropriate oversight.

### Time-Bound Role Assignments
- Limit the duration of elevated privileges to specific, predefined periods.

### Access Reviews and Auditing
- Audit who has privileged access, how often it is used, and whether it is still necessary.

### Security Alerts and Notifications
- Get real-time notifications for unwanted activity (e.g., unexpected role activations or suspicious behavior).
- Enables quick detection and response.

---

## Quick Review / Flashcard Candidates
- What does PIM stand for? -> Privileged Identity Management
- What is just-in-time access? -> Privileged roles are not held permanently; users request and activate them only when needed
- What are standing admin rights? -> Permanently assigned privileged access - risky if the identity is compromised
- What can be required when activating a role in PIM? -> Approval, MFA, and justification
- What does time-bound access mean? -> Roles are assigned for a limited duration with defined start and end dates
- Why notify on break glass account activation? -> It should almost never be used; activation could indicate compromise
- What does PIM prevent regarding Global Administrators? -> Removal of the last active Global Administrator / privileged role assignment
- Which Microsoft services can PIM manage privileged access for? -> Entra ID, Azure, and other Microsoft online services such as M365 and Intune
- Which license tier includes PIM? -> Entra ID P2 (per the earlier licensing section)