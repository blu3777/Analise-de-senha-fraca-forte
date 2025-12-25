import re

MIN_LENGTH = 8

def load_common_passwords(path="common_passwords.txt"):
    try:
        with open(path, "r") as f:
            return set(p.strip().lower() for p in f)
    except FileNotFoundError:
        return set()

def analyze_password(password, common_passwords):
    score = 0
    findings = []

    if len(password) >= MIN_LENGTH:
        score += 1
    else:
        findings.append("Password is too short")

    if re.search(r"[A-Z]", password):
        score += 1
    else:
        findings.append("Missing uppercase letter")

    if re.search(r"[a-z]", password):
        score += 1
    else:
        findings.append("Missing lowercase letter")

    if re.search(r"\d", password):
        score += 1
    else:
        findings.append("Missing number")

    if re.search(r"[!@#$%^&*(),.?\":{}|<>]", password):
        score += 1
    else:
        findings.append("Missing special character")

    if password.lower() in common_passwords:
        findings.append("Password found in common password list")
        score = 0

    if score <= 2:
        level = "WEAK"
    elif score <= 4:
        level = "MEDIUM"
    else:
        level = "STRONG"

    return level, findings

def main():
    common_passwords = load_common_passwords()

    print("=== Password Hygiene Analyzer ===")
    password = input("Enter a password to analyze: ")

    level, findings = analyze_password(password, common_passwords)

    print(f"\nPassword Strength: {level}")

    if findings:
        print("Findings:")
        for f in findings:
            print(f"- {f}")
    else:
        print("No issues found. Password follows good practices.")

if __name__ == "__main__":
    main()