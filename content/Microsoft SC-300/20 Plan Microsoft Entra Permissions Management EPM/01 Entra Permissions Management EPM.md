# Microsoft Entra Permissions Management (EPM)

## Market Challenge
- Over **40,000 permissions** can be granted across Azure, AWS, and GCP.
- In reality, identities use only about **1%** of the permissions granted.
- Especially a problem in hybrid and multi-cloud environments.

---

## Purpose
- EPM is a **CIEM (Cloud Infrastructure Entitlement Management)** solution (the transcript shows "CM"; the abbreviation is CIEM).
- CIEM products provide **visibility and control** over permissions for any identity and any resource in Azure, AWS, and GCP.
- Covers more than human identities: also **workload identities** (e.g., managed identities).

---

## Main Features
- **Visibility** of permissions across Azure, AWS, and GCP.
- **Control and enforcement** of those permissions.
- **Automated monitoring** of permissions.

---

## Why Organizations Need It
- Permissions management is a central piece of a **Zero Trust** strategy; identity is a core pillar of security.
- Implement **least privilege** access across the entire infrastructure.
- Most organizations use a **multi-cloud** strategy, so they lack a single pane of glass for permissions and face more complexity.
- Identities in cloud services keep growing, so **high-risk cloud permissions** are exploding.
- A larger attack surface follows from more identities and more privileged identities.
- Security teams are under pressure to keep access secure and compliant.
- Cloud providers have **inconsistent access management models**:
  - The logic of role-based access is similar across Azure, AWS, and GCP.
  - The services and methods differ, so a tool must unify the logic across all three.

---

## Example Risks EPM Can Monitor
These are just three examples; many more exist.

| Platform | Risk |
|---|---|
| **Azure VM** | Over-provisioned active users (possibly privileged) who can interact with the machine |
| **AWS Lambda / Azure Functions** | "Super serverless functions": functions with excessive privileges effectively give privileged remote code execution |
| **GCP Kubernetes Engine (GKE)** | Inactive users with lingering access |

---

## Three Core Capabilities: Discover, Remediate, Monitor

### 1. Discover
- Assess permission risk by evaluating the **gap between permissions granted and permissions used**.
- Checks over time whether granted permissions are used in production.
- Features:
  - **Cross-cloud permissions discovery**
  - **Permission Creep Index (PCI)**: shows whether and how permissions are leveraged
  - **Permission usage analytics**: shows whether permissions are used effectively

### 2. Remediate
- **Right-size** permissions based on usage.
- **Grant new permissions on demand**.
- **Automate just-in-time (JIT) access** for cloud resources.
- Automated deletion of permissions unused for a period (e.g., 90 days).

### 3. Monitor
- Detect anomalous activity with **machine learning alerts**.
- Generate **forensic reports** (identities, actions, resources).
- Comprehensive visibility: which identity did what, where, and when.
- Automate least privileged access.
- Unify access policies across **IaaS** (e.g., virtual machines), not just serverless services.

---

## Alerting in EPM
Four types of alerts:
1. **Statistical anomaly** (e.g., unused permissions that should be removed)
2. **Rule-based anomaly**
3. **Permissions analytics**
4. **Activity**

### Example Alert Condition (logic)
- Authentication system type is Azure, AWS, or GCP (combined with an AND gate).
- AND the authentication system is a specific one (e.g., "authentication system one").
- AND the username is a **break glass account** (rarely used, so suspicious if active).
- AND optionally the resource is **critical**.
- If all conditions match, trigger remediation based on defined attributes.

![[Pasted image 20261210215303.png]]

---


## Quick Review / Flashcard Candidates
- What does EPM stand for? -> Entra Permissions Management
- What does CIEM stand for? -> Cloud Infrastructure Entitlement Management
- How many permissions can be granted across Azure, AWS, and GCP? -> Over 40,000
- What percentage of granted permissions do identities typically use? -> About 1%
- What are the three core EPM capabilities? -> Discover, Remediate, Monitor
- What does the Permission Creep Index (PCI) show? -> How and whether granted permissions are actually used
- What is a "super serverless function"? -> A serverless function (Lambda/Azure Function) with excessive privileges, acting as privileged remote code execution
- What are the four EPM alert types? -> Statistical anomaly, rule-based anomaly, permissions analytics, activity
- What does the Discover step compare? -> Permissions granted versus permissions used
- Which identity types does EPM cover? -> Human and workload identities (e.g., managed identities)
- Why is a break glass account used in the alert example? -> It should rarely be used, so any activity is suspicious
- Which clouds does EPM support? -> Azure, AWS, and GCP