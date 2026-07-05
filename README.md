# VulnScanner Pro - Web Application Vulnerability Scanner

A full-stack cybersecurity web application that scans websites for common security misconfigurations including missing security headers, open directories, exposed sensitive files, SSL/TLS certificate issues, dangerous HTTP methods, and insecure cookies.

## Features

- Security Headers Analysis - Checks for 7 critical HTTP security headers
- Open Directory Detection - Scans 25+ common paths for exposed files/directories
- SSL/TLS Certificate Validation - Verifies certificate validity, expiry, and cipher suites
- HTTP Methods Audit - Detects dangerous HTTP methods (PUT, DELETE, TRACE, CONNECT)
- Cookie Security Scan - Identifies missing Secure, HttpOnly, SameSite flags
- Risk Scoring - Calculates a 0-100 risk score with severity breakdown
- Export Reports - Download scan results as JSON or CSV
- Modern Cyber UI - Dark theme with matrix rain, scanlines, custom cursor, glassmorphism

## File Structure

```
vuln_scanner/
  app.py                    # Flask backend with real scanning engine
  requirements.txt          # Python dependencies
  README.md                 # This file
  templates/
    base.html               # Base template with cursor, scanlines, modals
    login.html              # Login page with matrix rain effect
    dashboard.html          # Dashboard with stats and module cards
    scan.html               # Scanner interface with terminal console
  static/
    css/
      style.css             # Dark cyber theme, glassmorphism, animations
    js/
      app.js                # Custom cursor, auth guards, toast notifications
```

## How to Run

1. Install dependencies:
   ```
   pip install -r requirements.txt
   ```

2. Run the application:
   ```
   python app.py
   ```

3. Open your browser and go to:
   ```
   http://localhost:5000
   ```

4. Login with any email and password (demo auth)

5. Navigate to "New Scan" and enter a target URL like:
   - `https://example.com`
   - `httpbin.org`
   - Your own website

## Technology Stack

- **Backend**: Python + Flask + Requests + BeautifulSoup + SSL
- **Frontend**: HTML5 + Vanilla JS + CSS3 (no frameworks)
- **Security**: Real HTTP analysis, certificate validation, header inspection
- **UI/UX**: Dark cyber theme, custom cursor, glassmorphism, matrix rain, scanlines

## Security Checks Performed

| Check | Description |
|-------|-------------|
| X-Frame-Options | Clickjacking protection |
| X-Content-Type-Options | MIME sniffing prevention |
| Strict-Transport-Security | HTTPS enforcement |
| Content-Security-Policy | XSS mitigation |
| X-XSS-Protection | Legacy XSS filter |
| Referrer-Policy | Referrer leakage control |
| Permissions-Policy | Browser feature restrictions |

## Author

Built for educational and cybersecurity awareness purposes.
