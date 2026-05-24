# ALU Regex Data Extraction Project

## Overview

This project demonstrates how regular expressions (regex) can be used to:

- Extract structured information from messy raw text
- Validate realistic production-style input
- Detect potentially malicious or unsafe content
- Safely handle sensitive information

The program processes raw API-like text and extracts multiple data types while applying validation and security-focused filtering.

---

# Features

The program extracts and validates:

- Email addresses
- ALU-specific email addresses
- URLs
- Phone numbers
- Credit card numbers
- HTML tags

---

# ALU Email Validation

The following ALU email domains are validated:

- @alueducation.com
- @alumni.alueducation.com
- @si.alueducation.com

Only properly formatted addresses are accepted.

---

# Security Considerations

This project demonstrates defensive programming techniques.

## 1. Malicious Input Detection

The program searches for suspicious patterns such as:

- Script injection attempts
- SQL injection keywords
- Unsafe operators

Examples:

```txt
<script>alert('xss')</script>
DROP TABLE users;
admin' OR '1'='1


2. Sensitive Data Protection
Sensitive information is masked before output.
Credit Card Masking
Example:
4111-1111-1111-1111

Becomes:
************1111

Email Masking
Example:
sarah@gmail.com

Becomes:
s****@gmail.com


Project Structure
alu-regex-data-extraction_teacher-example/
├── input/
│   └── raw-text.txt
├── src/
│   └── main.py
├── output/
│   └── sample-output.json
└── README.md


How to Run
Step 1
Open a terminal inside the project folder.
Step 2
Run the Python program:
python src/main.py


Output
The extracted results are saved in:
output/sample-output.json


Regex Patterns Used
Email Pattern
r'\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b'

ALU Email Validation
r'\b[a-zA-Z0-9._%+-]+@(?:alueducation\.com|alumni\.alueducation\.com|si\.alueducation\.com)\b'

URL Pattern
r'https?://[^\s\"\'>]+'

Phone Number Pattern
r'(?:\+\d{1,3}[\s-]?)?(?:\(?\d{2,4}\)?[\s-]?)?\d{3}[\s-]?\d{4}'

Credit Card Pattern
r'\b(?:\d[ -]*?){15,16}\b'

