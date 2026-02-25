def calculate_risk(password_score, phishing_risk, breach_risk, exposure):

    risk = 0

    risk += (10 - password_score) * 3
    risk += phishing_risk * 0.25
    risk += breach_risk * 0.25
    risk += exposure * 0.25

    risk = int(min(max(risk,0),100))

    if risk >= 75:
        threat = "HIGH attack probability"

    elif risk >= 40:
        threat = "MEDIUM attack probability"

    else:
        threat = "LOW attack probability"

    return risk, threat