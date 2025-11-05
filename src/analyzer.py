from parser import parse_firewall_log
from visualize import plot_attack_counts
import pandas as pd
import json
import sys

def detect_suspicious(events):
    """Detect IPs with abnormal number of failed (DENY) attempts."""
    df = pd.DataFrame(events)
    deny_df = df[df["action"] == "DENY"]

    brute_ips = deny_df["src"].value_counts()
    suspects = brute_ips[brute_ips >= 5]  # threshold

    findings = {ip: {"failed_attempts": int(count)} for ip, count in suspects.items()}
    return findings

if __name__ == "__main__":
    log_path = "logs/firewall.log"
    if len(sys.argv) > 1:
        log_path = sys.argv[1]
    
    print("[+] Parsing logs...")
    logs = parse_firewall_log(log_path)
    results = detect_suspicious(logs)

    if results:
        print("[!] Suspicious IPs detected:")
        for ip, data in results.items():
            print(f"{ip} → {data['failed_attempts']} failed attempts")
    else:
        print("[✔] No suspicious activity detected.")

    with open("suspicious.json", "w") as f:
        json.dump(results, f, indent=2)

    print("[✔] Results saved to suspicious.json")
    plot_attack_counts(results)