# Microsoft Sentinel - Workflow and Incident Correlation

## Typical Sentinel Workflow
1. Set up the Sentinel workspace.
2. Ingest logs (e.g., via data connectors into the Log Analytics workspace).
3. Develop **analytic rules** (detections).
4. Rules generate **alerts**, which are grouped into **incidents**.
5. Analysts work on incidents, either:
   - Manually, or
   - Through **automation rules** and **playbooks** (Sentinel has comprehensive automation features).

![[Pasted image 20261210202202.png]]

---

## Analytic Rules
- Your detections / use cases.
- Query against the logs ingested into Sentinel.
- Output: alerts and incidents.

---

## Incident Correlation: Events → Alerts → Incidents

### Events
- Any action that is **not necessarily malicious**.
- Examples:
  - A user logging in
  - A firewall receiving a packet from the internet
- Volume: millions to billions of events.

### Alerts
- Interesting events are grouped or promoted to alerts.
- Created by **analytic rules** and **machine learning** running in the Sentinel backend.
- Only a small fraction of total events become alerts.
- Alerts are NOT incidents.

### Incidents
- Related alerts are grouped into a single incident.
- Goal: one incident containing several alerts that logically belong together, built from millions to billions of underlying events.
- This is the unit the SOC analyst actually works on.

---

## Correlation Funnel

| Stage | Volume | Created By |
|---|---|---|
| Events | Millions to billions | Log sources |
| Alerts | A fraction of events | Analytic rules, machine learning |
| Incidents | Fewest; groups of related alerts | Alert grouping |

---

## Quick Review / Flashcard Candidates
- What are analytic rules in Sentinel? -> Detections/use cases that query ingested logs to produce alerts and incidents
- What is an event? -> Any action, not necessarily malicious (e.g., a user login, a firewall receiving a packet)
- Is an alert the same as an incident? -> No; alerts are grouped into incidents
- What produces alerts in Sentinel? -> Analytic rules and machine learning
- What is the goal of correlation? -> Reduce billions of events to a small number of meaningful incidents
- What two automation features does Sentinel offer for incident response? -> Automation rules and playbooks
- What must be set up before developing analytic rules? -> A Sentinel workspace with ingested logs (via data connectors)