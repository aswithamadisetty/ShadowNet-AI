import re

def analyze_password(password):

    score = 0

    if len(password) >= 8:
        score += 2

    if re.search("[A-Z]", password):
        score += 2

    if re.search("[a-z]", password):
        score += 2

    if re.search("[0-9]", password):
        score += 2

    if re.search("[@#$%^&+=]", password):
        score += 2

    return {"score": score}