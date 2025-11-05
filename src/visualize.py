import matplotlib.pyplot as plt

def plot_attack_counts(data):
    """Plot a simple bar chart for suspicious IP activity."""
    if not data:
        print("No suspicious activity to plot.")
        return

    ips = list(data.keys())
    counts = [v["failed_attempts"] for v in data.values()]

    plt.figure(figsize=(8, 4))
    plt.bar(ips, counts, color="#ff4d4d")
    plt.xlabel("Source IPs")
    plt.ylabel("Failed Attempts")
    plt.title("Detected Suspicious IP Activity")
    plt.xticks(rotation=20)
    plt.tight_layout()
    plt.savefig("attack_summary.png")
    print("[✔] Graph saved as attack_summary.png")