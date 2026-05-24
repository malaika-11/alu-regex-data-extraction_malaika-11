import re
import json
from pathlib import Path

# ==========================================================
# ALU REGEX DATA EXTRACTION PROJECT
# ==========================================================
# This program demonstrates:
# 1. Regex-based extraction of structured data
# 2. Validation of extracted information
# 3. Security awareness and defensive handling of input
# 4. Safe handling of sensitive data
# ==========================================================

# ----------------------------------------------------------
# FILE PATHS
# ----------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent.parent
INPUT_FILE = BASE_DIR / "input" / "raw-text.txt"
OUTPUT_FILE = BASE_DIR / "output" / "sample-output.json"


# ----------------------------------------------------------
# READ RAW INPUT TEXT
# ----------------------------------------------------------
with open(INPUT_FILE, "r", encoding="utf-8") as file:
    raw_text = file.read()


# ==========================================================
# SECURITY CHECKS
# ==========================================================
# The input is NOT trusted automatically.
# These patterns identify suspicious or malicious content.
# ==========================================================

suspicious_patterns = [
    r"<script.*?>.*?</script>",      # XSS attempt
    r"\bDROP\s+TABLE\b",          # SQL injection keyword
    r"('|--|;|\bOR\b|\bAND\b)",  # Injection-like operators
]


# ----------------------------------------------------------
# FIND SUSPICIOUS INPUTS
# ----------------------------------------------------------
def find_suspicious_entries(text):
    flagged = []

    for pattern in suspicious_patterns:
        matches = re.findall(pattern, text, re.IGNORECASE | re.DOTALL)

        if matches:
            flagged.extend(matches)

    return flagged


# ==========================================================
# REGEX PATTERNS
# ==========================================================

# ----------------------------------------------------------
# EMAIL ADDRESSES
# ----------------------------------------------------------
# Supports:
# - dots
# - underscores
# - numbers
# - hyphens
# - common email domains
# ----------------------------------------------------------
email_pattern = re.compile(
    r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b"
)


# ----------------------------------------------------------
# ALU-SPECIFIC EMAIL VALIDATION
# ----------------------------------------------------------
alu_email_pattern = re.compile(
    r"\b[a-zA-Z0-9._%+-]+@(?:alueducation\.com|alumni\.alueducation\.com|si\.alueducation\.com)\b"
)


# ----------------------------------------------------------
# URLS
# ----------------------------------------------------------
# Supports:
# - http
# - https
# - query parameters
# ----------------------------------------------------------
url_pattern = re.compile(
    r"https?://[^\s\"'>]+"
)


# ----------------------------------------------------------
# PHONE NUMBERS
# ----------------------------------------------------------
# Supports:
# - international format
# - spaces
# - dashes
# - parentheses
# ----------------------------------------------------------
phone_pattern = re.compile(
    r"(?:\+\d{1,3}[\s-]?)?(?:\(?\d{2,4}\)?[\s-]?)?\d{3}[\s-]?\d{4}"
)


# ----------------------------------------------------------
# CREDIT CARD NUMBERS
# ----------------------------------------------------------
# Supports:
# - spaces
# - dashes
# - 15 or 16 digits
# ----------------------------------------------------------
credit_card_pattern = re.compile(
    r"\b(?:\d[ -]*?){15,16}\b"
)


# ----------------------------------------------------------
# HTML TAGS
# ----------------------------------------------------------
html_tag_pattern = re.compile(
    r"<[^>]+>"
)


# ==========================================================
# VALIDATION FUNCTIONS
# ==========================================================

# ----------------------------------------------------------
# VALIDATE CREDIT CARD LENGTH
# ----------------------------------------------------------
def validate_card(card):
    digits = re.sub(r"\D", "", card)
    return len(digits) in [15, 16]


# ----------------------------------------------------------
# MASK CREDIT CARD NUMBERS
# ----------------------------------------------------------
# Prevents unnecessary exposure of sensitive information.
# Example:
# 4111111111111111 -> ************1111
# ----------------------------------------------------------
def mask_card(card):
    digits = re.sub(r"\D", "", card)
    return "*" * (len(digits) - 4) + digits[-4:]


# ----------------------------------------------------------
# MASK EMAILS PARTIALLY
# ----------------------------------------------------------
# Example:
# sarah@gmail.com -> s****@gmail.com
# ----------------------------------------------------------
def mask_email(email):
    username, domain = email.split("@")

    if len(username) <= 1:
        hidden = "*"
    else:
        hidden = username[0] + "*" * (len(username) - 1)

    return f"{hidden}@{domain}"


# ==========================================================
# EXTRACTION FUNCTIONS
# ==========================================================

# ----------------------------------------------------------
# EXTRACT EMAILS
# ----------------------------------------------------------
def extract_emails(text):
    return sorted(set(email_pattern.findall(text)))


# ----------------------------------------------------------
# EXTRACT ALU EMAILS
# ----------------------------------------------------------
def extract_alu_emails(text):
    return sorted(set(alu_email_pattern.findall(text)))


# ----------------------------------------------------------
# EXTRACT URLS
# ----------------------------------------------------------
def extract_urls(text):
    return sorted(set(url_pattern.findall(text)))


# ----------------------------------------------------------
# EXTRACT PHONE NUMBERS
# ----------------------------------------------------------
def extract_phone_numbers(text):
    return sorted(set(phone_pattern.findall(text)))


# ----------------------------------------------------------
# EXTRACT CREDIT CARDS
# ----------------------------------------------------------
def extract_credit_cards(text):
    matches = credit_card_pattern.findall(text)

    valid_cards = []

    for card in matches:
        if validate_card(card):
            valid_cards.append(mask_card(card))

    return sorted(set(valid_cards))


# ----------------------------------------------------------
# EXTRACT HTML TAGS
# ----------------------------------------------------------
def extract_html_tags(text):
    return sorted(set(html_tag_pattern.findall(text)))


# ==========================================================
# PROCESS EXTRACTION
# ==========================================================

emails = extract_emails(raw_text)
alu_emails = extract_alu_emails(raw_text)
urls = extract_urls(raw_text)
phones = extract_phone_numbers(raw_text)
credit_cards = extract_credit_cards(raw_text)
html_tags = extract_html_tags(raw_text)
suspicious_entries = find_suspicious_entries(raw_text)


# ==========================================================
# SAFE OUTPUT STRUCTURE
# ==========================================================
# Sensitive information is masked before output.
# ==========================================================

results = {
    "emails": [mask_email(email) for email in emails],
    "alu_emails": alu_emails,
    "urls": urls,
    "phone_numbers": phones,
    "credit_cards": credit_cards,
    "html_tags": html_tags,
    "security_flags": suspicious_entries,
    "summary": {
        "total_emails": len(emails),
        "total_alu_emails": len(alu_emails),
        "total_urls": len(urls),
        "total_phone_numbers": len(phones),
        "total_credit_cards": len(credit_cards),
        "suspicious_items_detected": len(suspicious_entries),
    }
}


# ==========================================================
# WRITE OUTPUT JSON FILE
# ==========================================================
with open(OUTPUT_FILE, "w", encoding="utf-8") as output:
    json.dump(results, output, indent=4)


# ==========================================================
# CONSOLE SUMMARY
# ==========================================================
print("=" * 55)
print("ALU REGEX DATA EXTRACTION SUMMARY")
print("=" * 55)

print(f"Emails Found: {len(emails)}")
print(f"ALU Emails Found: {len(alu_emails)}")
print(f"URLs Found: {len(urls)}")
print(f"Phone Numbers Found: {len(phones)}")
print(f"Credit Cards Found: {len(credit_cards)}")
print(f"HTML Tags Found: {len(html_tags)}")
print(f"Suspicious Entries Detected: {len(suspicious_entries)}")

print("\nExtraction completed successfully.")
print(f"Results saved to: {OUTPUT_FILE}")

