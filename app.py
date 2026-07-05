import os
import re
import ssl
import json
import socket
import urllib.request
from urllib.parse import urljoin, urlparse
from datetime import datetime
from functools import wraps

import requests
import certifi
from bs4 import BeautifulSoup
from flask import Flask, render_template, request, jsonify, send_from_directory
from flask_cors import CORS
from werkzeug.utils import secure_filename

app = Flask(__name__, template_folder='templates', static_folder='static')
CORS(app)
app.secret_key = os.urandom(24)

# Security headers that should be present
SECURITY_HEADERS = {
    'X-Frame-Options': {
        'severity': 'Medium',
        'description': 'Prevents clickjacking attacks by controlling iframes',
        'recommendation': 'Set to DENY or SAMEORIGIN'
    },
    'X-Content-Type-Options': {
        'severity': 'Medium',
        'description': 'Prevents MIME type sniffing',
        'recommendation': 'Set to nosniff'
    },
    'Strict-Transport-Security': {
        'severity': 'High',
        'description': 'Enforces HTTPS connections',
        'recommendation': 'Set max-age=31536000; includeSubDomains'
    },
    'Content-Security-Policy': {
        'severity': 'High',
        'description': 'Mitigates XSS and data injection attacks',
        'recommendation': 'Define a strict policy for script/style sources'
    },
    'X-XSS-Protection': {
        'severity': 'Low',
        'description': 'Legacy XSS filter (modern browsers use CSP instead)',
        'recommendation': 'Set to 1; mode=block (or rely on CSP)'
    },
    'Referrer-Policy': {
        'severity': 'Low',
        'description': 'Controls referrer information leakage',
        'recommendation': 'Set to strict-origin-when-cross-origin'
    },
    'Permissions-Policy': {
        'severity': 'Low',
        'description': 'Restricts browser feature usage',
        'recommendation': 'Disable unused features like camera, microphone'
    },
}

# Common paths to check for open directories / exposed files
COMMON_PATHS = [
    '/robots.txt',
    '/.git/',
    '/.env',
    '/.htaccess',
    '/config.php',
    '/wp-config.php',
    '/admin/',
    '/phpmyadmin/',
    '/.svn/',
    '/.DS_Store',
    '/server-status',
    '/api/',
    '/backup/',
    '/debug/',
    '/phpinfo.php',
    '/test/',
    '/tmp/',
    '/uploads/',
    '/.well-known/',
    '/crossdomain.xml',
    '/sitemap.xml',
    '/.dockerenv',
    '/swagger-ui.html',
    '/api/swagger-ui.html',
    '/actuator/',
    '/.aws/',
    '/.ssh/',
    '/id_rsa',
    '/id_rsa.pub',
    '/.bash_history',
    '/.mysql_history',
]

# Dangerous HTTP methods
DANGEROUS_METHODS = ['PUT', 'DELETE', 'TRACE', 'CONNECT', 'OPTIONS', 'PATCH']


def is_valid_url(url):
    parsed = urlparse(url)
    return bool(parsed.netloc) and parsed.scheme in ('http', 'https')


def get_ssl_info(hostname, port=443):
    """Check SSL certificate info"""
    try:
        context = ssl.create_default_context(cafile=certifi.where())
        with socket.create_connection((hostname, port), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                version = ssock.version()
                
                expiry = cert.get('notAfter', '')
                issuer = cert.get('issuer', [])
                subject = cert.get('subject', [])
                
                # Parse expiry date
                expiry_date = None
                if expiry:
                    try:
                        expiry_date = datetime.strptime(expiry, '%b %d %H:%M:%S %Y %Z')
                    except:
                        pass
                
                days_until_expiry = None
                if expiry_date:
                    days_until_expiry = (expiry_date - datetime.utcnow()).days
                
                return {
                    'valid': True,
                    'version': version,
                    'cipher': cipher[0] if cipher else 'Unknown',
                    'expiry': expiry,
                    'days_until_expiry': days_until_expiry,
                    'issuer': ', '.join(['='.join(p) for p in issuer[0]]) if issuer else 'Unknown',
                    'subject': ', '.join(['='.join(p) for p in subject[0]]) if subject else 'Unknown',
                }
    except Exception as e:
        return {
            'valid': False,
            'error': str(e),
            'version': None,
            'cipher': None,
            'expiry': None,
            'days_until_expiry': None,
            'issuer': None,
            'subject': None,
        }


def scan_security_headers(url):
    """Scan for missing security headers"""
    results = []
    try:
        response = requests.get(url, timeout=15, allow_redirects=True,
                                headers={'User-Agent': 'VulnScanner/1.0'})
        headers = response.headers
        
        for header, info in SECURITY_HEADERS.items():
            present = header in headers
            value = headers.get(header, '')
            
            # Check if the value is actually secure
            secure = True
            issue = None
            
            if present:
                if header == 'X-Frame-Options':
                    secure = value.upper() in ['DENY', 'SAMEORIGIN']
                    if not secure:
                        issue = f"Weak value: '{value}'. Use DENY or SAMEORIGIN."
                elif header == 'X-Content-Type-Options':
                    secure = value.lower() == 'nosniff'
                    if not secure:
                        issue = f"Incorrect value: '{value}'. Must be 'nosniff'."
                elif header == 'Strict-Transport-Security':
                    secure = 'max-age' in value.lower()
                    if not secure:
                        issue = f"Missing max-age directive."
                elif header == 'Content-Security-Policy':
                    secure = len(value) > 10 and 'default-src' in value.lower()
                    if not secure:
                        issue = f"CSP is too weak or missing default-src."
                elif header == 'X-XSS-Protection':
                    secure = '1' in value
                    if not secure:
                        issue = f"XSS protection is disabled."
            
            status = 'Pass' if present and secure else 'Fail'
            if present and not secure:
                status = 'Warning'
            
            results.append({
                'header': header,
                'present': present,
                'value': value if present else None,
                'status': status,
                'severity': info['severity'],
                'description': info['description'],
                'recommendation': issue if issue else info['recommendation'],
            })
        
        # Check for server info leakage
        server = headers.get('Server', '')
        powered_by = headers.get('X-Powered-By', '')
        
        return results, server, powered_by, response.status_code
    except Exception as e:
        return [], '', '', 0


def check_open_directories(url):
    """Check for open directories and exposed files"""
    results = []
    
    for path in COMMON_PATHS:
        target = urljoin(url, path)
        try:
            resp = requests.get(target, timeout=8, allow_redirects=False,
                                headers={'User-Agent': 'VulnScanner/1.0'})
            status = resp.status_code
            
            if status == 200:
                # Check if it's actually an open directory
                is_dir_listing = False
                content_type = resp.headers.get('Content-Type', '')
                
                if 'text/html' in content_type:
                    soup = BeautifulSoup(resp.text, 'html.parser')
                    title = soup.find('title')
                    title_text = title.get_text().lower() if title else ''
                    
                    # Apache/Nginx directory listing indicators
                    dir_indicators = [
                        'index of', 'directory listing', 'folder listing',
                        'parent directory', 'directory of'
                    ]
                    body_text = soup.get_text().lower()
                    is_dir_listing = any(ind in title_text or ind in body_text 
                                         for ind in dir_indicators)
                
                # Check for exposed sensitive files
                is_sensitive = any(s in path.lower() for s in [
                    '.git', '.env', 'config', 'wp-config', 'phpmyadmin',
                    '.htaccess', '.ssh', 'id_rsa', '.bash_history',
                    '.mysql_history', '.dockerenv', '.aws'
                ])
                
                severity = 'Critical' if is_sensitive else ('Medium' if is_dir_listing else 'Info')
                
                results.append({
                    'path': path,
                    'url': target,
                    'status': status,
                    'accessible': True,
                    'is_directory_listing': is_dir_listing,
                    'is_sensitive_file': is_sensitive,
                    'severity': severity,
                    'content_length': len(resp.content),
                })
            elif status == 401 or status == 403:
                results.append({
                    'path': path,
                    'url': target,
                    'status': status,
                    'accessible': False,
                    'is_directory_listing': False,
                    'is_sensitive_file': False,
                    'severity': 'Info',
                    'content_length': 0,
                })
        except Exception:
            pass
    
    return results


def check_http_methods(url):
    """Check which HTTP methods are allowed"""
    results = []
    parsed = urlparse(url)
    target = f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}"
    
    for method in DANGEROUS_METHODS:
        try:
            if method == 'OPTIONS':
                resp = requests.options(target, timeout=8,
                                        headers={'User-Agent': 'VulnScanner/1.0'})
                allow_header = resp.headers.get('Allow', '')
                if allow_header:
                    allowed = [m.strip() for m in allow_header.split(',')]
                    results.append({
                        'method': 'OPTIONS',
                        'allowed': True,
                        'allowed_methods': allowed,
                        'status': resp.status_code,
                        'dangerous': False,
                    })
            else:
                resp = requests.request(method, target, timeout=8,
                                        headers={'User-Agent': 'VulnScanner/1.0'})
                allowed = resp.status_code < 405
                results.append({
                    'method': method,
                    'allowed': allowed,
                    'allowed_methods': [],
                    'status': resp.status_code,
                    'dangerous': allowed and method in ['PUT', 'DELETE', 'TRACE', 'CONNECT'],
                })
        except Exception:
            results.append({
                'method': method,
                'allowed': False,
                'allowed_methods': [],
                'status': 0,
                'dangerous': False,
            })
    
    return results


def check_cookies_security(url):
    """Check cookie security flags"""
    results = []
    try:
        response = requests.get(url, timeout=10, allow_redirects=True,
                                headers={'User-Agent': 'VulnScanner/1.0'})
        
        if 'Set-Cookie' in response.headers:
            cookies = response.headers.getall('Set-Cookie') if hasattr(response.headers, 'getall') else [response.headers['Set-Cookie']]
            
            for cookie_str in cookies:
                issues = []
                if 'Secure' not in cookie_str:
                    issues.append('Missing Secure flag')
                if 'HttpOnly' not in cookie_str:
                    issues.append('Missing HttpOnly flag')
                if 'SameSite' not in cookie_str:
                    issues.append('Missing SameSite attribute')
                elif 'SameSite=None' in cookie_str and 'Secure' not in cookie_str:
                    issues.append('SameSite=None requires Secure flag')
                
                if issues:
                    results.append({
                        'cookie': cookie_str.split(';')[0],
                        'issues': issues,
                        'severity': 'Medium' if 'HttpOnly' in issues else 'Low',
                    })
    except Exception:
        pass
    
    return results


def calculate_risk_score(header_results, directory_results, method_results, cookie_results, ssl_info):
    """Calculate overall risk score (0-100, lower is better)"""
    score = 100
    
    # Deduct for missing headers
    for h in header_results:
        if h['status'] == 'Fail':
            if h['severity'] == 'High':
                score -= 10
            elif h['severity'] == 'Medium':
                score -= 6
            elif h['severity'] == 'Low':
                score -= 2
        elif h['status'] == 'Warning':
            score -= 3
    
    # Deduct for open directories
    for d in directory_results:
        if d['accessible']:
            if d['severity'] == 'Critical':
                score -= 15
            elif d['severity'] == 'Medium':
                score -= 8
            elif d['severity'] == 'Info':
                score -= 2
    
    # Deduct for dangerous HTTP methods
    for m in method_results:
        if m.get('dangerous'):
            score -= 8
    
    # Deduct for insecure cookies
    score -= len(cookie_results) * 4
    
    # Deduct for SSL issues
    if ssl_info and not ssl_info.get('valid'):
        score -= 20
    elif ssl_info and ssl_info.get('days_until_expiry') is not None:
        if ssl_info['days_until_expiry'] < 30:
            score -= 10
        elif ssl_info['days_until_expiry'] < 90:
            score -= 5
    
    return max(0, min(100, score))


def get_risk_level(score):
    if score >= 80:
        return 'Low', '#00ff41'
    elif score >= 60:
        return 'Medium', '#ffaa00'
    elif score >= 40:
        return 'High', '#ff6600'
    else:
        return 'Critical', '#ff0040'


@app.route('/')
def index():
    return render_template('login.html')


@app.route('/login')
def login_page():
    return render_template('login.html')


@app.route('/dashboard')
def dashboard():
    return render_template('dashboard.html')


@app.route('/scan')
def scan_page():
    return render_template('scan.html')


@app.route('/api/auth/login', methods=['POST'])
def api_login():
    data = request.get_json() or {}
    email = data.get('email', '')
    password = data.get('password', '')
    
    # Simple auth for demo - in production use proper auth
    if email and password:
        return jsonify({
            'success': True,
            'token': 'demo-jwt-token-12345',
            'user': {'email': email, 'name': email.split('@')[0]}
        })
    return jsonify({'success': False, 'error': 'Invalid credentials'}), 401


@app.route('/api/scan', methods=['POST'])
def api_scan():
    data = request.get_json() or {}
    url = data.get('url', '').strip()
    
    if not url:
        return jsonify({'success': False, 'error': 'URL is required'}), 400
    
    # Ensure URL has scheme
    if not url.startswith(('http://', 'https://')):
        url = 'https://' + url
    
    if not is_valid_url(url):
        return jsonify({'success': False, 'error': 'Invalid URL format'}), 400
    
    # Parse hostname for SSL check
    parsed = urlparse(url)
    hostname = parsed.netloc.split(':')[0]
    
    # Perform all scans
    header_results, server, powered_by, status_code = scan_security_headers(url)
    directory_results = check_open_directories(url)
    method_results = check_http_methods(url)
    cookie_results = check_cookies_security(url)
    
    # SSL check only for HTTPS
    ssl_info = None
    if url.startswith('https://'):
        ssl_info = get_ssl_info(hostname)
    
    # Calculate risk score
    score = calculate_risk_score(header_results, directory_results, method_results, cookie_results, ssl_info)
    risk_level, risk_color = get_risk_level(score)
    
    # Count findings
    critical = sum(1 for d in directory_results if d['severity'] == 'Critical')
    high = sum(1 for h in header_results if h['status'] == 'Fail' and h['severity'] == 'High') + \
           sum(1 for m in method_results if m.get('dangerous')) + \
           (1 if ssl_info and not ssl_info.get('valid') else 0)
    medium = sum(1 for h in header_results if h['status'] in ('Fail', 'Warning') and h['severity'] == 'Medium') + \
             sum(1 for d in directory_results if d['severity'] == 'Medium') + \
             len(cookie_results)
    low = sum(1 for h in header_results if h['status'] == 'Fail' and h['severity'] == 'Low') + \
          sum(1 for d in directory_results if d['severity'] == 'Info')
    
    # Generate report
    report = {
        'success': True,
        'target': url,
        'scan_time': datetime.utcnow().isoformat() + 'Z',
        'status_code': status_code,
        'server_info': {
            'server_header': server,
            'x_powered_by': powered_by,
            'info_leakage': bool(server or powered_by),
        },
        'ssl': ssl_info,
        'headers': header_results,
        'directories': directory_results,
        'http_methods': method_results,
        'cookies': cookie_results,
        'score': score,
        'risk_level': risk_level,
        'risk_color': risk_color,
        'summary': {
            'critical': critical,
            'high': high,
            'medium': medium,
            'low': low,
            'total': critical + high + medium + low,
        },
        'recommendations': generate_recommendations(header_results, directory_results, method_results, cookie_results, ssl_info),
    }
    
    return jsonify(report)


def generate_recommendations(header_results, directory_results, method_results, cookie_results, ssl_info):
    """Generate actionable recommendations based on findings"""
    recommendations = []
    
    for h in header_results:
        if h['status'] in ('Fail', 'Warning'):
            recommendations.append({
                'severity': h['severity'],
                'category': 'Security Headers',
                'issue': f"{'Missing' if not h['present'] else 'Misconfigured'} header: {h['header']}",
                'fix': h['recommendation'],
            })
    
    for d in directory_results:
        if d['accessible']:
            recommendations.append({
                'severity': d['severity'],
                'category': 'Exposed Resources',
                'issue': f"Accessible path: {d['path']}",
                'fix': f"Restrict access to {d['path']} via .htaccess, nginx config, or remove if unused.",
            })
    
    for m in method_results:
        if m.get('dangerous'):
            recommendations.append({
                'severity': 'Medium',
                'category': 'HTTP Methods',
                'issue': f"Dangerous method allowed: {m['method']}",
                'fix': f"Disable {m['method']} in your web server configuration.",
            })
    
    for c in cookie_results:
        recommendations.append({
            'severity': c['severity'],
            'category': 'Cookies',
            'issue': f"Insecure cookie: {c['cookie'][:50]}...",
            'fix': f"Add: {'; '.join(c['issues'])}",
        })
    
    if ssl_info and not ssl_info.get('valid'):
        recommendations.append({
            'severity': 'Critical',
            'category': 'SSL/TLS',
            'issue': 'SSL certificate is invalid or self-signed',
            'fix': 'Install a valid SSL certificate from a trusted CA.',
        })
    elif ssl_info and ssl_info.get('days_until_expiry') is not None and ssl_info['days_until_expiry'] < 30:
        recommendations.append({
            'severity': 'High',
            'category': 'SSL/TLS',
            'issue': f"SSL certificate expires in {ssl_info['days_until_expiry']} days",
            'fix': 'Renew your SSL certificate immediately.',
        })
    
    return recommendations


@app.route('/api/export/json', methods=['POST'])
def export_json():
    data = request.get_json() or {}
    return jsonify(data)


@app.route('/api/export/csv', methods=['POST'])
def export_csv():
    import csv
    import io
    
    data = request.get_json() or {}
    output = io.StringIO()
    writer = csv.writer(output)
    
    writer.writerow(['Vulnerability Scanner Report'])
    writer.writerow(['Target', data.get('target', 'N/A')])
    writer.writerow(['Scan Time', data.get('scan_time', 'N/A')])
    writer.writerow(['Risk Score', f"{data.get('score', 0)}/100"])
    writer.writerow(['Risk Level', data.get('risk_level', 'N/A')])
    writer.writerow([])
    
    writer.writerow(['Security Headers'])
    writer.writerow(['Header', 'Present', 'Status', 'Severity', 'Recommendation'])
    for h in data.get('headers', []):
        writer.writerow([h['header'], 'Yes' if h['present'] else 'No', h['status'], h['severity'], h['recommendation']])
    writer.writerow([])
    
    writer.writerow(['Exposed Paths'])
    writer.writerow(['Path', 'Accessible', 'Severity'])
    for d in data.get('directories', []):
        writer.writerow([d['path'], 'Yes' if d['accessible'] else 'No', d['severity']])
    
    response = app.response_class(
        output.getvalue(),
        mimetype='text/csv',
        headers={'Content-Disposition': 'attachment; filename=scan_report.csv'}
    )
    return response


if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
