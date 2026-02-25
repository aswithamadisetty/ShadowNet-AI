from flask import Flask, render_template, request, jsonify
import sqlite3
from datetime import datetime

from security.password_strength import analyze_password
from ai.phishing_model import detect_phishing
from risk.risk_engine import calculate_risk

app = Flask(__name__)


###################################
# DATABASE INIT
###################################

def init_db():

    conn = sqlite3.connect("database.db")
    c = conn.cursor()

    c.execute("""
    CREATE TABLE IF NOT EXISTS scans(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT,
        risk_score INTEGER,
        threat TEXT,
        phishing TEXT,
        exposure INTEGER,
        time TEXT
    )
    """)

    conn.commit()
    conn.close()


init_db()


###################################
# HOME
###################################

@app.route("/")
def home():
    return render_template("index.html")


###################################
# SCAN FUNCTION
###################################

@app.route("/scan", methods=["POST"])
def scan():

    try:

        data = request.get_json()

        email = data.get("email")
        password = data.get("password")
        url = data.get("url")

        if not email or not password or not url:

            return jsonify({
                "risk_score": 0,
                "threat": "Invalid Input",
                "phishing_status": "Unknown",
                "exposure": 0
            })

        # PASSWORD ANALYSIS
        password_result = analyze_password(password)

        # PHISHING ANALYSIS
        phishing_result = detect_phishing(url)

        # BREACH SIMULATION
        breach_risk = 70 if "123" in password else 20

        # EXPOSURE SIMULATION
        exposure = 80 if "gmail" in email.lower() else 40

        # CALCULATE RISK
        risk_score, threat = calculate_risk(
            password_result["score"],
            phishing_result["risk"],
            breach_risk,
            exposure
        )

        # STORE DATABASE
        conn = sqlite3.connect("database.db")
        c = conn.cursor()

        c.execute("""
        INSERT INTO scans(email,risk_score,threat,phishing,exposure,time)
        VALUES(?,?,?,?,?,?)
        """,(
            email,
            risk_score,
            threat,
            phishing_result["status"],
            exposure,
            datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ))

        conn.commit()
        conn.close()

        return jsonify({
            "risk_score": risk_score,
            "threat": threat,
            "phishing_status": phishing_result["status"],
            "exposure": exposure
        })

    except Exception as e:

        print("ERROR:", e)

        return jsonify({
            "risk_score": 0,
            "threat": "Error",
            "phishing_status": "Error",
            "exposure": 0
        })


###################################
# HISTORY
###################################

@app.route("/history", methods=["GET"])
def history():

    conn = sqlite3.connect("database.db")
    c = conn.cursor()

    c.execute("SELECT email,risk_score,threat,time FROM scans ORDER BY id DESC")

    rows = c.fetchall()

    conn.close()

    result = []

    for row in rows:

        result.append({
            "email": row[0],
            "risk_score": row[1],
            "threat": row[2],
            "time": row[3]
        })

    return jsonify(result)


###################################
# CHATBOT
###################################

@app.route("/chat", methods=["POST"])
def chat():

    data = request.get_json()

    message = data.get("message","").lower()

    if "risk" in message:

        reply = "Your risk depends on password strength and phishing exposure."

    elif "password" in message:

        reply = "Use strong passwords with uppercase, lowercase, numbers and symbols."

    elif "phishing" in message:

        reply = "Phishing is a fake website used to steal user credentials."

    elif "safe" in message:

        reply = "Enable two factor authentication and avoid suspicious links."

    elif "improve" in message:

        reply = "Improve your password strength and reduce exposure."

    else:

        reply = "ShadowNet AI recommends strengthening your cybersecurity."

    return jsonify({"response": reply})


###################################

if __name__ == "__main__":
    app.run(debug=True)