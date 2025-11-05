🧠 Regex-Based Log & IP Analysis
📘 Overview
This project demonstrates how Python Regular Expressions (regex) can be used for automated log parsing and network security analysis.
It simulates a real-world scenario where a cybersecurity analyst must quickly extract device identifiers, IP addresses, and flag suspicious network activity from raw log data.

⚙️ Features
🔍 Extract outdated or vulnerable device IDs from log entries

🌐 Identify all valid IPv4 addresses in security logs

🚨 Flag suspicious IPs for further threat analysis

🧩 Modular Python structure for easy customization

💻 Lightweight and beginner-friendly implementation

🧰 Technologies Used
Python 3

Regular Expressions (re module)

Basic File I/O and String Parsing

(Optional) Use with network monitoring tools like tcpdump for live log feeds

🧪 How It Works
The script scans simulated device and log data using regex patterns.

It extracts:

Device IDs that match patterns such as r15... (older firmware).

All valid IPv4 addresses (e.g., 192.168.0.1).

The script then flags IPs that appear in a suspicious IP list for deeper inspection.


"""
Regex-Based Log and IP Analysis Automation
------------------------------------------
This script demonstrates how to use Python Regular Expressions (regex)
for basic log parsing and network security analysis.

Features:
- Extracts devices that match specific ID patterns (e.g., outdated OS)
- Identifies all valid IPv4 addresses from log data
- Flags suspicious or blacklisted IP addresses for review
"""

import re

# ----------------------------
# SECTION 1: DEVICE ANALYSIS
# ----------------------------

def find_outdated_devices(device_log: str, pattern: str = r"r15\w+") -> list:
    """
    Extract devices that match a given regex pattern.
    Example: Devices starting with 'r15' (older OS versions)
    """
    return re.findall(pattern, device_log)


# ----------------------------
# SECTION 2: IP ADDRESS ANALYSIS
# ----------------------------

def extract_ip_addresses(log_data: str) -> list:
    """
    Extract all valid IPv4 addresses from log data.
    """
    ip_pattern = r"\b\d{1,3}(?:\.\d{1,3}){3}\b"
    return re.findall(ip_pattern, log_data)


def flag_suspicious_ips(ip_list: list, flagged: list) -> None:
    """
    Compare IPs against a list of flagged/suspicious addresses.
    Print the result for each IP.
    """
    print("\n--- IP Address Status ---")
    for ip in ip_list:
        if ip in flagged:
            print(f"⚠️  The IP address {ip} has been flagged for further analysis.")
        else:
            print(f"✅ The IP address {ip} appears normal.")


# ----------------------------
# SECTION 3: MAIN FUNCTION
# ----------------------------

def main():
    # Device log example
    device_data = """
    r262c36 67bv8fy 41j1u2e r151dm4 1270t3o 42dr56i r15xk9h
    2j33krk 253be78 ac742a1 r15u9q5 zh86b2l ii286fq 9x482kt
    6oa6m6u x3463ac i4l56nq g07h55q 081qc9t r159r1u
    """


    --- Outdated Devices ---
['r151dm4', 'r15xk9h', 'r15u9q5', 'r159r1u']

--- Valid IP Addresses ---
['192.168.152.148', '192.168.22.115', '192.168.190.178', '192.168.213.128', '192.168.168.144']

--- IP Address Status ---
✅ The IP address 192.168.152.148 appears normal.
✅ The IP address 192.168.22.115 appears normal.
⚠️  The IP address 192.168.190.178 has been flagged for further analysis.
✅ The IP address 192.168.213.128 appears normal.
⚠️  The IP address 192.168.168.144 has been flagged for further analysis.
### 💡 Example Output
<img width="769" height="221" alt="image" src="https://github.com/user-attachments/assets/4dad95f3-4820-467a-ba53-209c2894ef96" />

