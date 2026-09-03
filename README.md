# 🛡️ Network Monitoring & Mini IDS Tool

A Python-based **Network Monitoring and Mini Intrusion Detection System (IDS)** that analyzes network packet captures and converts raw traffic into clear, actionable security and network health insights.

Upload any `.pcap` or `.pcapng` file and receive an automated analysis of network performance, protocol traffic, potential attacks, and security issues — without manually inspecting packets.

---

## Features

| Category                | What It Detects                                                             |
| ----------------------- | --------------------------------------------------------------------------- |
| **TCP Health**          | Retransmissions, packet loss indicators, handshake latency, slow handshakes |
| **Protocol Analysis**   | TCP, UDP, ICMP, and other traffic composition                               |
| **DNS Monitoring**      | Total queries and failed responses such as NXDOMAIN and SERVFAIL            |
| **HTTP Analysis**       | HTTP 4xx client errors and 5xx server errors                                |
| **Intrusion Detection** | SSH brute-force attempts, SYN floods, port scans, and ICMP errors           |
| **Reports**             | Metrics CSV, recommendations CSV, and full JSON reports                     |

---

## 📸 Screenshots

> Upload → Analyse → View Results → Download Reports

### Dashboard
<img width="1913" height="988" alt="1" src="https://github.com/user-attachments/assets/07b3e619-3686-4d59-8f44-e56ab6ddcc0f" />

### Network Analysis Results
<img width="1916" height="836" alt="2" src="https://github.com/user-attachments/assets/e9b0711b-add4-431b-aebf-01de7888e2fc" />
<img width="1916" height="836" alt="3" src="https://github.com/user-attachments/assets/16c0e915-36a7-442a-bd62-247865ac26f5" />
<img width="1916" height="836" alt="4" src="https://github.com/user-attachments/assets/fa82130e-1b39-451f-af61-c25601f154e9" />
<img width="1916" height="836" alt="5" src="https://github.com/user-attachments/assets/08cfee26-a3f6-4fe4-9134-1c4a08890a9b" />

### Report results
<img width="1916" height="836" alt="6" src="https://github.com/user-attachments/assets/7b60d263-cd91-47cc-8b6f-8e628c62dce4" />
<img width="1916" height="836" alt="7" src="https://github.com/user-attachments/assets/4c7fe7b3-68dd-47dd-914e-8e1c231182e9" />
<img width="1916" height="836" alt="8" src="https://github.com/user-attachments/assets/741fd1fb-62a9-4700-906b-e6345ecabc3b" />

---

## 🛠️ Tech Stack

* **Scapy** — Deep packet parsing and network protocol analysis
* **Streamlit** — Interactive web dashboard
* **Pandas** — Metrics aggregation and CSV export
* **Matplotlib** — Network traffic and security visualizations
* **Python** — Core application and analysis engine

---

## ⚙️ Installation

### 1. Clone the Repository

```bash
git clone https://github.com/UdeeshaJayendra/Network_monitoring_tool.git
cd Network_monitoring_tool
```

### 2. Install Dependencies

```bash
pip install -r requirements.txt
```

### 3. Launch the Dashboard

```bash
streamlit run app.py
```

The application will open in your browser.

---

## 📂 Usage

###  Web Dashboard

1. Start the application:

```bash
streamlit run app.py
```

2. Open the Streamlit dashboard.

3. Upload a `.pcap` or `.pcapng` file.

4. Click **▶ Analyse**.

5. Review:

   * Network traffic statistics
   * TCP health metrics
   * DNS and HTTP errors
   * IDS security alerts
   * Visual charts
   * Security recommendations

6. Download the generated reports.

The application allows reports to be downloaded **without re-uploading or re-analyzing the capture file**.

---

## Command Line Usage

### Analyse a PCAP File

```bash
python analyze_pcap.py analyse -i path/to/capture.pcap -o reports/
```

### Live Capture and Analysis

```bash
python analyze_pcap.py capture --interface eth0 --duration 30 -o reports/
```

> Live capture requires the necessary permissions and may require `tshark`.

---

## 📊 Metrics Produced

The tool generates metrics including:

```text
Total Packets
Total TCP Packets
Total UDP Packets
Total ICMP Packets

TCP Retransmissions
Total TCP Handshakes
Slow TCP Handshakes
Average Handshake Latency
IP Pairs with Packet Loss

Total DNS Queries
Failed DNS Queries

HTTP 4xx Errors
HTTP 5xx Errors

SSH Brute-force Sources
SYN Flood Sources
Port Scan Sources

ICMP Errors
```

---

# 🔍 Detection Logic

##  TCP Retransmissions

The tool identifies retransmissions by detecting repeated data-carrying TCP segments using:

```text
(src, dst, sport, dport, seq)
```

Pure SYN packets, RST packets, and zero-payload ACK packets are excluded because they can legitimately reuse sequence numbers.

---

##  TCP Handshake Latency

For each SYN-ACK packet, the analyzer finds the **latest SYN sent before it** on the same flow.

This approach:

* Handles retransmitted SYN packets
* Prevents duplicate handshake matches
* Produces more accurate latency measurements

Slow handshakes are flagged when latency exceeds:

```text
0.5 seconds
```

---

##  Packet Loss Indicator

Retransmissions are used as an in-capture indicator of possible packet loss.

IP pairs are flagged when retransmitted data segments exceed:

```text
5 retransmissions
```

This helps identify potentially unstable network communication paths.

---

##  Port Scan Detection

Port scan detection analyzes only **TCP SYN packets**, representing new connection attempts.

Traffic is grouped by:

```text
Source IP → Destination IP
```

A potential port scan is detected when a source probes more than:

```text
15 unique destination ports
```

This approach reduces false positives caused by servers using multiple ephemeral ports.

---

##  SSH Brute-force Detection

The tool detects possible SSH brute-force attempts by counting **SYN packets sent to port 22**.

A source IP is flagged when it exceeds:

```text
5 SSH connection attempts
```

Only SYN packets are counted to avoid incorrectly flagging legitimate SSH sessions containing many data packets.

---

##  SYN Flood Detection

Potential SYN flood activity is detected when a source IP sends more than:

```text
200 SYN packets
```

The threshold is designed to reduce false positives from normal active clients.

---

##  DNS Failure Detection

The analyzer identifies genuine DNS failures by checking DNS response codes, including:

* **NXDOMAIN** — Domain does not exist
* **SERVFAIL** — Server failure

This avoids incorrectly treating normal DNS traffic as failed queries.

---

##  HTTP Error Detection

HTTP responses are inspected from raw packet payloads to identify:

* **4xx Client Errors**
* **5xx Server Errors**

---

##  ICMP Error Tracking

The tool tracks important ICMP errors, including:

* Destination Unreachable
* Time Exceeded / TTL Exceeded

These errors can help identify routing, connectivity, or network configuration issues.

---

# 📈 Visualizations

The Streamlit dashboard provides graphical insights such as:

* 📊 Protocol traffic composition
* 🔁 TCP health metrics
* 🛡️ IDS threat detection charts
* 📉 Network performance indicators

---

#  Generated Reports

After analysis, the following reports can be downloaded:

###  Metrics Report

Contains calculated network and protocol metrics.

```text
metrics.csv
```

###  Recommendations Report

Contains automated recommendations based on detected network or security issues.

```text
recommendations.csv
```

###  Full Analysis Report

Contains the complete analysis results.

```text
report.json
```

---

# 📁 Project Structure

```text
Network_monitoring_tool/
│
├── analyze_pcap.py          # Core analysis engine and CLI
├── app.py                   # Streamlit web dashboard
├── requirements.txt         # Python dependencies
│
├── pcap_data/
│   └── smallFlows.pcap      # Sample packet capture
│
├── docs/
│   └── screenshots/         # Application screenshots
│       ├── dashboard.png
│       ├── analysis-results.png
│       └── ids-detection.png
│
└── README.md
```

---

# ✅ Accuracy Validation

The tool was validated against independent packet capture files.

| PCAP File         | Metrics Verified | Accuracy |
| ----------------- | ---------------: | -------: |
| `smallFlows.pcap` |          16 / 16 |     100% |
| `small.pcap`      |          16 / 16 |     100% |

The results were verified against the expected ground truth from the packet captures.

---

#  Key Highlights

* Automated `.pcap` and `.pcapng` analysis
* No manual packet inspection required
* Network health monitoring
* TCP performance analysis
* DNS and HTTP error detection
* Mini Intrusion Detection System
* Interactive Streamlit dashboard
* Downloadable CSV and JSON reports
* Visual network and security insights

---

---

# 👤 Author

**Udeesha Jayendra**

---

