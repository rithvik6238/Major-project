import random

ips = [
    "192.168.1.10",
    "192.168.1.20",
    "10.0.0.5",
    "172.16.1.8"
]

with open("auth_large.log","w") as f:

    for i in range(2000):

        ip = random.choice(ips)

        f.write(
            f"Failed password for root from {ip}\n"
        )