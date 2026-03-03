# SOC & Cloud Log Monitor

A Python-based Security Operations Center (SOC) simulator that monitors both local system logs and cloud service logs for suspicious activity. This project generates actionable alerts in CSV and HTML formats, simulating a real-world blue team workflow.

## Overview
The SOC & Cloud Log Monitor is designed to detect potential security incidents in both **on-premises systems** and **cloud environments** (AWS, Azure, GCP). It is ideal for learning SOC monitoring, alerting, and log analysis.

## Features
- **Failed Login Detection:** Flags multiple failed login attempts to identify brute-force attacks.
- **Off-Hours Access Monitoring:** Detects logins during unusual hours (e.g., 10 PM – 5 AM).
- **Suspicious Cloud Activity:** Identifies unusual console access or sensitive cloud service actions.
- **Reporting:** Generates both **CSV** and **HTML reports** for auditing and visualization.
- **Modular & Configurable:** Thresholds, folder paths, and alert rules can be easily customized.

## Folder Structure
