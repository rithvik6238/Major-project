from flask import Flask, render_template
from detector import detect_attacks

app = Flask(__name__)

@app.route("/")

def dashboard():

    attacks = detect_attacks()

    total = len(attacks)

    high_risk = [
        attack for attack in attacks
        if attack['status'] == "ATTACK"
    ]

    return render_template(
        "dashboard.html",
        attacks=attacks,
        total=total,
        high_risk=len(high_risk)
    )

if __name__ == "__main__":
    app.run(debug=True)