from parser import parse_firewall_log
from visualize import plot_attack_counts
import pandas as pd
import json
import sys
from collections import defaultdict
import argparse

def detect_suspicious(events, threshold=5):
    """Detect IPs with abnormal number of failed (DENY) attempts."""
    df = pd.DataFrame(events)
    deny_df = df[df["action"] == "DENY"]

    # Basic brute force detection
    brute_ips = deny_df["src"].value_counts()
    suspects = brute_ips[brute_ips >= threshold]

    # Port scanning detection
    port_scan_data = defaultdict(set)
    for _, row in deny_df.iterrows():
        port_scan_data[row["src"]].add(row["port"])
    
    findings = {}
    
    # Add brute force findings
    for ip, count in suspects.items():
        findings[ip] = {
            "failed_attempts": int(count),
            "ports_targeted": len(port_scan_data[ip]),
            "attack_type": "brute_force" if count >= threshold else "unknown"
        }
    
    # Add port scanning findings (5+ different ports)
    for ip, ports in port_scan_data.items():
        if len(ports) >= 5 and ip not in findings:
            attempt_count = len(deny_df[deny_df["src"] == ip])
            findings[ip] = {
                "failed_attempts": attempt_count,
                "ports_targeted": len(ports),
                "attack_type": "port_scan"
            }
    
    return findings

def generate_report(findings, events):
    """Generate a detailed security report."""
    df = pd.DataFrame(events)
    total_events = len(df)
    deny_events = len(df[df["action"] == "DENY"])
    
    report = {
        "summary": {
            "total_events": total_events,
            "blocked_attempts": deny_events,
            "suspicious_ips": len(findings),
            "threat_level": "HIGH" if len(findings) > 3 else "MEDIUM" if len(findings) > 0 else "LOW"
        },
        "threats": findings
    }
    return report

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Network Log Analyzer - Cybersecurity Tool")
    parser.add_argument("logfile", nargs="?", default="logs/firewall.log", help="Path to firewall log file")
    parser.add_argument("--threshold", type=int, default=5, help="Threshold for suspicious activity (default: 5)")
    parser.add_argument("--output", default="security_report.json", help="Output file for results")
    
    args = parser.parse_args()
    
    print(f"🛡️  NETWORK LOG ANALYZER - Security Assessment")
    print(f"{'='*50}")
    print(f"[+] Analyzing: {args.logfile}")
    print(f"[+] Threshold: {args.threshold} failed attempts")
    print()
    
    try:
        logs = parse_firewall_log(args.logfile)
        findings = detect_suspicious(logs, args.threshold)
        report = generate_report(findings, logs)
        
        print(f"📊 SECURITY SUMMARY")
        print(f"   Total Events: {report['summary']['total_events']}")
        print(f"   Blocked Attempts: {report['summary']['blocked_attempts']}")
        print(f"   Threat Level: {report['summary']['threat_level']}")
        print()
        
        if findings:
            print("[🚨] THREATS DETECTED:")
            for ip, data in findings.items():
                attack_type = data.get('attack_type', 'unknown').upper()
                print(f"   {ip} → {data['failed_attempts']} attempts | {data['ports_targeted']} ports | {attack_type}")
        else:
            print("[✅] No suspicious activity detected.")
        
        # Save detailed report
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2)
        
        print(f"\n[✔] Detailed report saved to {args.output}")
        plot_attack_counts(findings)
        
    except FileNotFoundError:
        print(f"[❌] Error: Log file '{args.logfile}' not found!")
    except Exception as e:
        print(f"[❌] Error: {str(e)}")