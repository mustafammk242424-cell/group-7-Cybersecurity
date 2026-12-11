# [03CIT4067] Cybersecurity Project — Group 7 (Topic 15)

## Project Overview
**Design and Implementation of a Web Application Security Risk Detection and Remediation Demonstration System Based on OWASP Top 10**

This repository archives Group 7's Term 1 deliverables, bi-weekly meeting records (Weeks 5–13), empirical Kali Linux benchmark evidence, custom Flask remediation middleware, and the 3-in-1 hybrid inspection engine (**PySec-Hybrid Inspector V2.1**) aligned strictly with **OWASP Top 10: 2025** (`A01:2025`, `A02:2025`, `A05:2025`, and `A10:2025`).

> **Lab Isolation Notice:** All vulnerability probing and remediation tests are strictly executed within isolated local Docker containers (`127.0.0.1:3000`) and local Kali Linux VM environments (`127.0.0.1:5000`).

## Core Stack & Components
- **Target Application:** OWASP Juice Shop (Docker container, `http://127.0.0.1:3000`)
- **Remediation Middleware:** `flask_remediation_mw.py` — enforces `A02:2025` security headers (`CSP`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, restricted CORS) and `A10:2025` deterministic Fail-Closed `HTTP 503` responses with structured `AUTH_FAIL_CLOSED` JSON audit logging (`http://127.0.0.1:5000`).
- **3-in-1 Inspection Engine:** `pysec_hybrid_inspector_v2.py` (V2.1) — combines Tool 1 Passive Security Header Audit (`A02:2025`), Tool 2 Active SQLi Prober with Error-based and Boolean-based Auth-Bypass detection (`A05:2025`), and Tool 3 Fail-Closed Resilience Checker (`A10:2025`).
- **Benchmarking Tools Evaluated:** OWASP ZAP 2.17.0, Nikto v2.6.0, and Burp Suite Community Edition v2026.3.2.

## Team Members & Supervisor
- **Supervisor:** Dr. LIAM XU (CTIHE Institute of Higher Education)
- **Team Leader:** WONG Lai Man (Max) — Student ID: 24810493
- **Team Members:** KHAN Muhammad Mustafa, ZOU Tao

## Repository Structure
- `3-in-1-Inspection-Tool-and-Results/` — `pysec_hybrid_inspector_v2.py` (V2.1), `flask_remediation_mw.py`, `test_inspector_self_check.py`, and initial V2 Kali Linux empirical reports (`.json` and `.txt`) for Port 3000 and Port 5000.
- `AS_7/` — Assignment 03 deliverables (`AS_7_Proposal.pdf`, `AS_7_Slides.pptx`, `AS_7_GenAIForm.pdf`).
- `[03CIT4067]_Week_5_Progress_Update_&_Phase_1_Deliverables_Group_7_Topic15/` — Meeting #1 ISO-named agenda/minutes (`2026-10-06`), Report #1, and Appendix A.
- `[03CIT4067]_Week_7_Progress_Update_&_Phase_2_Deliverables_Group_7_Topic15/` — Meeting #2 ISO-named agenda/minutes (`2026-10-20`), Report #2, Phase 2 Complete Report, Appendix C, and Chapter 5 evidence captures.
- `[03CIT4067]_Week_9_Progress_Update_&_Phase_3_Deliverables_Group_7_Topic15/` — Meeting #3 ISO-named agenda/minutes (`2026-11-03`), Report #3, baseline ZAP scan, and architectural diagrams.
- `[03CIT4067]_Week_11_Progress_Update_&_Phase_2_Deliverables_Group_7_Topic15/` — Meeting #4 ISO-named agenda/minutes (`2026-11-17`), Report #4, Architecture Design Rationale, and Week 11 ZAP 2.17.0 verification log.
- `[03CIT4067]_Week_13_Progress_Update_&_Phase_2_Deliverables_Group_7_Topic15/` — Meeting #5 ISO-named agenda/minutes (`2026-12-01`), Report #5, and Kali Linux 3-tool benchmark & Flask `AUTH_FAIL_CLOSED` audit evidence (`Burp/`, `Flask_Middleware/`, `Nikto/`, `ZAP/`).

## Privacy & Academic Integrity Policy
In compliance with Meeting #5 Decision `D-5.2`, individual Working Journal reflections (D4: `WorkingJournal_<StudentID>_Reflection.pdf`) and unredacted personal contact screenshots are permanently excluded from this public repository and submitted exclusively via Blackboard.

> **Working Journal Note:** The `WorkingJournal_7_Journal.pdf` archived under Week 9 is an early Term 1 draft; the consolidated final Term 1 Working Journal package (D1–D4 and GenAI Declaration Form) is submitted exclusively via Blackboard.