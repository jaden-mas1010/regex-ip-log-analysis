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

    outdated = find_outdated_devices(device_data)
    print("\n--- Outdated Devices ---")
    print(outdated)

    # Log data example
    log_data = """
    eraab 2022-05-10 6:03:41 192.168.152.148
    iuduike 2022-05-09 6:46:40 192.168.22.115
    smartell 2022-05-09 19:30:32 192.168.190.178
    rjensen 2022-05-11 0:59:26 192.168.213.128
    daquino 2022-05-08 7:02:35 192.168.168.144
    """

    valid_ips = extract_ip_addresses(log_data)
    print("\n--- Valid IP Addresses ---")
    print(valid_ips)

    # Suspicious IP list (for example)
    flagged_ips = [
        "192.168.190.178",
        "192.168.96.200",
        "192.168.174.117",
        "192.168.168.144"
    ]

    flag_suspicious_ips(valid_ips, flagged_ips)


# ----------------------------
# ENTRY POINT
# ----------------------------
if __name__ == "__main__":
    main()
