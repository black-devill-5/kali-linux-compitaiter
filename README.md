# Auth Security Audit Tool

## Overview

The Auth Security Audit Tool is a defensive, ethical security auditing application designed for Kali Linux. It performs passive, non-intrusive security assessments of authentication systems to help identify potential vulnerabilities and improve security posture.

**IMPORTANT: This tool is for defensive security auditing only. It must never be used for unauthorized access, brute-force attacks, or any illegal activities.**

## Purpose

This tool audits and evaluates login page security protections for systems that you own or have explicit written permission to test. It provides:

- Login page detection and analysis
- Security header inspection
- Rate-limiting and account lockout detection
- CAPTCHA and MFA indicator detection
- OWASP-aligned risk scoring
- Comprehensive reporting with remediation recommendations

## Legal and Ethical Notice

- **Authorization Required**: You must have explicit written permission to audit any system.
- **Defensive Only**: This tool performs passive checks only. No active exploitation or unauthorized access attempts.
- **Compliance**: Ensure compliance with all applicable laws and regulations.
- **Disclaimer**: See [DISCLAIMER.md](DISCLAIMER.md) for full legal disclaimer.

## Features

### Security Checks
- Passive login page detection
- Authentication security header analysis
- Cookie security flag inspection
- Rate-limiting protection detection
- Account lockout signal detection
- CAPTCHA presence detection
- MFA/OTP indicator detection
- Response time analysis

### GUI Interface
- Dark hacker-style theme
- Professional layout with tabs
- Real-time progress tracking
- Comprehensive logging

### Reporting
- Risk scoring (Secure/Medium/Weak)
- Detailed findings with evidence
- Remediation recommendations
- Export to HTML and TXT formats

## Installation

1. Clone or download this repository
2. Navigate to the project directory
3. Run the setup script:

```bash
chmod +x run.sh
./run.sh
```

This will create a virtual environment, install dependencies, and launch the tool.

### Manual Installation

```bash
python3 -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
pip install -r requirements.txt
python src/main.py
```

## Usage

1. Launch the tool using `run.sh`
2. Read and accept the disclaimer
3. Enter the target URL (must be authorized)
4. Configure scan options
5. Run the audit
6. Review results and export reports

## Requirements

- Python 3.8+
- Kali Linux (recommended)
- Internet connection for target analysis

## Dependencies

See [requirements.txt](requirements.txt) for full list.

## Architecture

```
auth_security_audit/
├── src/
│   ├── main.py              # Application entry point
│   ├── gui/
│   │   ├── main_window.py   # Main GUI window
│   │   └── ...
│   ├── auditor/
│   │   ├── login_detector.py # Login page detection
│   │   ├── security_checks.py # Security analysis
│   │   └── ...
│   └── utils/
│       ├── logger.py        # Logging utilities
│       └── ...
├── docs/
│   ├── README.md
│   └── DISCLAIMER.md
├── requirements.txt
└── run.sh
```

## Contributing

This is an educational and defensive security tool. Contributions should maintain ethical standards and defensive focus.

## License

This project is provided for educational purposes. Use responsibly and in compliance with applicable laws.

## Contact

For questions or issues, please ensure you have read the disclaimer and are using this tool ethically.