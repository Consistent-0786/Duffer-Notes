## What Is Entitlement Management?
- An **identity governance feature** (not a standalone service) that manages identity and access lifecycles at scale.
- Automates:
  - Access request workflows
  - Access assignments
  - Access reviews
  - Access expiration

---

## Why Is It Needed?
- People need access to groups, applications, and SharePoint Online sites to do their jobs.
- Managing this access is difficult because requirements constantly change (new apps added, users need more access rights).
- It becomes even more complex with **external organizations/users**:
  - You may not know who in the other organization needs access to your resources.
  - They may not know which applications, groups, or sites your organization uses.

---

## How It Works: Access Packages
- Users request **role-based provisioning** through **access packages**.
- Access packages can be created per role, e.g., developers, HR, marketing.
- Workflow:
  1. An access package is defined (once) containing the resources a role needs.
  2. A user (e.g., Alice) requests the access package.
  3. An approver (another person/group) approves the request.
  4. The user is granted access to the resources.
- Resources can include:
  - Applications
  - Azure resources
  - Microsoft Teams
  - Groups and SharePoint Online sites
- Key benefit: define the package once, then hand it to many people - makes identity management **scalable**.

---

## Requesters: Internal and External
- Access packages can be requested by both **internal** and **external** identities.
- Example: build an access package for external consultants so they can collaborate in Teams.

---

## Collections
- **Collections** can be used to manage the resources and access packages.

---

## Licensing Requirement
- Licenses are required for:
  - **Reviewers / approvers**
  - **Requesters**

---

## Quick Review / Flashcard Candidates
- Is Entitlement Management a standalone service? -> No, it is a feature of identity governance
- What does Entitlement Management automate? -> Access request workflows, assignments, reviews, and expiration
- What is an access package? -> A predefined bundle of resources (apps, groups, Teams, SharePoint sites) that users can request, typically based on a role
- Can external users request access packages? -> Yes, both internal and external identities can
- What is used to manage resources and access packages together? -> Collections
- Who needs licenses for Entitlement Management? -> Requesters and reviewers/approvers
- What problem does Entitlement Management solve for external collaboration? -> Neither side knows who needs access to what; access packages define this once, in a scalable way