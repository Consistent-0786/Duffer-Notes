# Detections in Microsoft Sentinel: Analytic Rules

## What Are Detections?
- Detecting threats and responding to them is the core purpose of a SIEM.
- In Sentinel, detections are called **analytic rules**.
- Equivalent to what other SIEMs call **use cases** or **correlation rules**.
- Written and defined in **KQL (Kusto Query Language)**.

---

## Rule Templates
- Sentinel ships with **500+ rule templates** provided by Microsoft.
- Templates can be used as-is or adapted to your needs.
- Useful when starting out: a ready-made list of rules used across most Sentinel customers.

---

## Limits
- Maximum of **512 analytic rules per workspace**.
- Additional limits apply to certain rule types (covered later in the course).

---

## The Seven Types of Analytic Rules:

1. **Scheduled Rules**
	- **Execute KQL queries at regular intervals.**    
	- **Detect suspicious activities in security logs.**    
	- **Example: Detect 5 or more failed login attempts.**    

> [!tip] **Remember: Periodic threat detection.**

2. **Near-Real-Time (NRT) Rules**
	- Detect suspicious activities with very low latency.    
	- Analyze incoming security events frequently.    
	- Example: Quickly detect suspicious sign-ins.    

> [!tip] Remember: Fast threat detection.

3. **Anomaly Rules**
	- Identify unusual activities compared with normal behavior.    
	- Use anomaly detection techniques.    
	- Example: Login from an unusual location.    

> [!tip] Remember: Detect abnormal behavior.

4. **Threat Intelligence Rules**
	- Use known threat indicators (IOCs) to detect threats.    
	- Identify malicious IPs, domains, and file hashes.    
	- Example: Detect communication with a known malicious IP.    

> [!tip] Remember: Detect known threats.

5. **Fusion Rules**
	- Correlate multiple security alerts and signals.    
	- Identify sophisticated, multi-stage attacks.    
	- Example: Connect suspicious login activity with malware detection.    

> [!tip] Remember: Connect multiple signals to detect advanced attacks.

6. **Microsoft Security Rules**
	- Use Microsoft's built-in security analytics and detection capabilities.    
	- Analyze security signals from supported Microsoft security products.    
	- Example: Detect threats using Microsoft Defender security data.    

> [!tip] Remember: Microsoft-powered threat detection.

7. **Machine Learning-Based Behavior Analytics (ML Behavior Analytics)**
	- Uses machine learning to analyze user and entity behavior.    
	- Identifies suspicious behavioral patterns.    
	- Example: Detect unusual user activity or abnormal access patterns.    

> [!tip] Remember: Machine learning detects suspicious behavior.

## Quick Revision

|Rule type|Main purpose|
|---|---|
|Scheduled|Periodic detection|
|NRT|Low-latency detection|
|Anomaly|Unusual behavior|
|Threat Intelligence|Known malicious indicators|
|Fusion|Correlate multiple signals|
|Microsoft Security|Built-in Microsoft detections|
|ML Behavior Analytics|Machine learning-based detection|

> [!warning] Important Custom detections are a separate capability, not an official seventh Microsoft Sentinel analytics rule type.

---

## Quick Review / Flashcard Candidates
- What are detections called in Sentinel? -> Analytic rules
- What other names do other SIEMs use for them? -> Use cases or correlation rules
- What language are analytic rules written in? -> KQL (Kusto Query Language)
- How many rule templates does Sentinel provide? -> 500+
- What is the maximum number of analytic rules per workspace? -> 512
- How many analytic rule types exist? -> Seven
- Name the seven types. -> Scheduled, near real-time, Fusion, ML behavior analytics, threat intelligence, Microsoft security, anomaly
- Why are rule templates useful? -> They give a starting set of proven detections that can be adapted to your environment