def detect_phishing(url):

    suspicious = ["fake","login","bonus",".ru",".xyz"]

    risk = 10

    for word in suspicious:
        if word in url.lower():
            risk += 20

    status = "PHISHING" if risk >= 60 else "SAFE"

    return {
        "risk": risk,
        "status": status
    }