# UEBA in Microsoft Sentinel

## What Is UEBA?
- **User and Entity Behavior Analytics**.
- Purpose: find a "needle in the haystack" among the raw events ingested into Sentinel.
- Identifies **deviations from an entity's baseline** at a very early stage.
- Output: **anomalies**, not alerts or incidents.

---

## Where Anomalies Sit in the Hierarchy
- Anomalies are an **early-stage indicator** of potentially malicious activity.
- They come before alerts and incidents.
- They may or may not be malicious, but can signal that something bad is going on.

Events -> Anomalies (UEBA) -> Alerts -> Incidents

---

## How UEBA Works: Behavior Profiling
- UEBA builds a **baseline** by learning the typical behavior of an entity (e.g., a user or an Azure resource).
- Deviations from that baseline are flagged as anomalies.

### Attributes Considered in the Baseline
- **Geolocation**: where the entity typically operates.
- **User blast radius**: how much damage a compromised user could cause.
  - Privileged users have a higher blast radius than standard users.
- **Threat indicators** gathered.
- **User resolution** (resolving identities).
- **Host/IP data**.

---

## Using UEBA in Sentinel Operations
- Data sources (on-premises, SaaS, other clouds) are ingested into **Log Analytics and Sentinel**.
- Entra data (e.g., audit logs) can also be ingested.
- When UEBA is enabled, you can include **Entra users** in the UEBA engine.
- The engine identifies anomalies for those users.
- Anomalies arrive in **Log Analytics and Sentinel**, so they can be used in **incident handling**.

---

## Quick Review / Flashcard Candidates
- What does UEBA stand for? -> User and Entity Behavior Analytics
- What is the main purpose of UEBA? -> Detect deviations from an entity's baseline early (needle in a haystack)
- What does UEBA output? -> Anomalies
- Are anomalies necessarily malicious? -> No, they may only indicate potentially malicious activity at an early stage
- What is behavior profiling? -> Learning an entity's typical behavior to establish a baseline
- Name attributes used in the baseline. -> Geolocation, user blast radius, threat indicators, user resolution, host/IP data
- Why do privileged users matter for blast radius? -> If compromised, they can cause more damage than standard users
- Where do UEBA anomalies end up? -> Log Analytics and Sentinel, where they support incident handling
- Can Entra users be included in UEBA? -> Yes, once UEBA is enabled and Entra data is ingested