import matplotlib.pyplot as plt

def generate_chart(data):

    ips = list(data.keys())
    attempts = list(data.values())

    plt.figure(figsize=(8,5))

    plt.bar(ips, attempts)

    plt.xlabel("IP Address")
    plt.ylabel("Failed Attempts")
    plt.title("Brute Force Attack Attempts")

    plt.xticks(rotation=20)

    plt.tight_layout()

    plt.savefig("static/chart.png")

    plt.close()