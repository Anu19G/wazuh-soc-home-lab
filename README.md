# 🛡️ Wazuh SOC Home Lab: Endpoint Monitoring, Custom Detection & Active Response

An enterprise-simulated Security Operations Center (SOC) lab built with **Wazuh v4.14.9** in Oracle VM VirtualBox. This project covers centralized log collection across Windows and Linux endpoints, granular **Sysmon** telemetry, real-time **File Integrity Monitoring (FIM)**, custom **MITRE ATT&CK**-mapped XML detection rules, a 6-panel SOC triage dashboard, and automated host-level containment using **Wazuh Active Response**.

---

## 🏗️ Lab Architecture

The lab operates inside an isolated VirtualBox NAT network (`10.0.2.0/24`) using custom port-forwarding rules and NAT gateway routing (`10.0.2.2`) for secure agent registration and telemetry forwarding.

| VM Role | Operating System | Agent Name | Resources | Key Components |
| :--- | :--- | :--- | :--- | :--- |
| **Central Wazuh Server** | Ubuntu Server 24.04 LTS | `wazuh` (Manager) | 8 GB RAM, 2 vCPU, 100 GB | Wazuh Manager, Indexer, Dashboard, Filebeat |
| **Windows Endpoint** | Windows 10 Pro | `Skyhunter-Windows` | 4 GB RAM, 60 GB | Wazuh Agent, Microsoft Sysmon (`sysmonconfig.xml`) |
| **Linux Endpoint** | Ubuntu 24.04.5 LTS | `Skyhunter-Linux` | 4 GB RAM, 20 GB | Wazuh Agent, SysmonForLinux (`collect-all.xml`), `iptables` |

### VirtualBox NAT Port Forwarding Rules
* **HTTPS (`4443` → `443`):** Wazuh Web Dashboard access (`https://127.0.0.1:4443`)
* **SSH (`2222` → `22` / `2223` → `22`):** Remote administration for the Wazuh Server and Linux Endpoint
* **Wazuh Agent (`1514` → `1514`):** Encrypted agent telemetry ingestion
* **Wazuh Enroll (`1515` → `1515`):** Automated agent key registration

---

## 🎯 Custom Detection Engineering (`rules/local_rules.xml`)

Six custom XML detection rules were authored in `/var/ossec/etc/rules/local_rules.xml` and mapped to **MITRE ATT&CK** techniques ([view full XML file](rules/local_rules.xml)):

| Rule ID | Severity | MITRE ATT&CK | Target Telemetry | Detection Logic & Purpose |
| :--- | :---: | :--- | :--- | :--- |
| **`100101`** | Level 10 | `T1110` (Brute Force) | Linux `sshd` | Correlates **3+ failed SSH logins** from the same source IP within 120 seconds. |
| **`100200`** | Level 12 | `T1078` (Valid Accounts) | Windows Event `4722` | Alerts when the disabled built-in `Guest` account is enabled (`targetUserName: ^Guest$`). |
| **`100300`** | Level 10 | `T1565.001` (Data Manipulation) | Wazuh `syscheck` | Escalates file modifications inside `C:\Company Data` or `/opt/company-data`. |
| **`100301`** | Level 12 | `T1070.004` (Indicator Removal) | Wazuh `syscheck` | Escalates file deletions inside monitored sensitive directories. |
| **`100320`** | Level 8 | `T1053.005` (Scheduled Task) | Windows Event `4698` | Establishes baseline visibility whenever a new Windows scheduled task is registered. |
| **`100321`** | Level 12 | `T1053.005` (Scheduled Task) | Parent Rule `100320` | Escalates scheduled tasks invoking script interpreters (`powershell.exe`, `cmd.exe`, `mshta`, `rundll32`) or running from `\Temp\` / `\AppData\`. |

---

## 📊 Custom SOC Triage Dashboard

Built a 6-panel visualization dashboard (**Skyhunter - Basic SOC Activity Overview**) on the `wazuh-archives-*` index pattern to streamline L1/L2 alert triage:
1. **Failed Windows Logons (Metric):** Tracks Event ID `4625` brute-force indicators.
2. **High-Severity Alerts (Metric):** Isolates alerts with `rule.level >= 10`.
3. **Windows Account Changes Over Time (Line Chart):** Monitors account lifecycle Event IDs (`4720`, `4722`, `4723`, `4724`, `4725`, `4726`, `4732`, `4733`, `4738`).
4. **MITRE ATT&CK Coverage (Donut Chart):** Breaks down custom rule hits by `rule.mitre.id`.
5. **Custom Detections Triage Log (Data Table):** Displays Endpoint, Rule ID, Description, and MITRE ID in a single view.
6. **Linux Failed SSH Authentication (Data Table):** Extracts timestamp, targeted user (`data.srcuser`), and attacker IP (`data.srcip`).

---

## ⚡ Automated Threat Containment (Active Response)

To move from passive monitoring to automated containment, Wazuh Active Response was configured to trigger `firewall-drop` locally on `Skyhunter-Linux` whenever correlation rule **`100101`** fires:
1. **Attack Simulation:** Executed 3 failed SSH login attempts from the host against `Skyhunter-Linux`.
2. **Automated Block:** Rule `100101` triggered `firewall-drop`, dynamically inserting the source IP (`10.0.2.2`) into the `INPUT` and `FORWARD` `DROP` chains in `iptables`.
3. **Verification & Remediation:** Verified the block via `sudo iptables -L -n --line-numbers` and restored lab connectivity via `sudo iptables -D INPUT 1` and `sudo iptables -D FORWARD 1`.

---

## 🛠️ Key Technical Challenges Resolved

* **VirtualBox NAT Isolation:** Engineered host-to-guest and guest-to-guest routing via VirtualBox port forwarding (`1514`, `1515`, `2222`, `2223`, `4443`) and configured agents to enroll via the NAT gateway (`10.0.2.2`).
* **Archive Index Field Mapping:** Enabled `<logall_json>yes</logall_json>` in `ossec.conf` and `archives: enabled: true` in `filebeat.yml`, then refreshed the `wazuh-archives-*` field cache to make nested Windows event fields searchable in visualizations.
* **XML Rule Field-Path Alignment:** Resolved non-firing custom rules by aligning decoded XML field names (`win.system.eventID` vs. OpenSearch's `data.win.system.eventID` display path) and chaining parent groups cleanly.

---

## 📄 Full Documentation
* **[Complete Lab Report (PDF)](docs/Wazuh_SOC_Home_Lab.pdf):** Full 46-page walkthrough covering VM deployment, Sysmon setup, telemetry validation, custom rules, dashboard configuration, and Active Response proof of concept.
