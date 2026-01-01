from .login_detector import LoginDetector
from .security_checks import SecurityChecks
from ..utils.logger import Logger
import json
from datetime import datetime

class AuthAuditor:
    """Main auditor class that coordinates all security checks"""

    def __init__(self, logger=None):
        self.logger = logger or Logger().get_logger()
        self.login_detector = LoginDetector(self.logger)
        self.security_checks = SecurityChecks(self.logger)

    def audit_url(self, url, progress_callback=None):
        """Perform complete audit on a URL"""
        results = {
            'url': url,
            'timestamp': datetime.now().isoformat(),
            'is_login_page': False,
            'checks': {},
            'risk_assessment': {},
            'recommendations': []
        }

        try:
            # Check if domain is blocked
            if self.security_checks.is_domain_blocked(url):
                raise ValueError("Domain is in blocklist. Cannot audit sensitive domains.")

            self.logger.info(f"Starting audit for {url}")

            # Step 1: Detect if it's a login page
            if progress_callback:
                progress_callback(10, "Detecting login page...")
            results['is_login_page'] = self.login_detector.is_login_page(url)

            if not results['is_login_page']:
                self.logger.warning(f"{url} does not appear to be a login page")
                results['recommendations'].append("Target URL does not appear to be a login page")

            # Step 2: Security headers
            if progress_callback:
                progress_callback(20, "Checking security headers...")
            results['checks']['headers'] = self.security_checks.check_security_headers(url)

            # Step 3: Rate limiting
            if progress_callback:
                progress_callback(40, "Testing rate limiting...")
            results['checks']['rate_limiting'] = self.security_checks.check_rate_limiting(url)

            # Step 4: CAPTCHA detection
            if progress_callback:
                progress_callback(50, "Detecting CAPTCHA...")
            results['checks']['captcha'] = self.security_checks.check_captcha_presence(url)

            # Step 5: MFA detection
            if progress_callback:
                progress_callback(60, "Checking MFA indicators...")
            results['checks']['mfa'] = self.security_checks.check_mfa_indicators(url)

            # Step 6: Cookie security
            if progress_callback:
                progress_callback(70, "Analyzing cookies...")
            results['checks']['cookies'] = self.security_checks.check_cookie_security(url)

            # Step 7: Response timing
            if progress_callback:
                progress_callback(80, "Analyzing response times...")
            results['checks']['timing'] = self.security_checks.analyze_response_times(url)

            # Step 8: Risk assessment
            if progress_callback:
                progress_callback(90, "Calculating risk score...")
            results['risk_assessment'] = self.security_checks.calculate_risk_score(results['checks'])

            # Compile recommendations
            results['recommendations'].extend(self._compile_recommendations(results))

            self.logger.info(f"Audit completed for {url}")

        except Exception as e:
            self.logger.error(f"Audit failed for {url}: {str(e)}")
            results['error'] = str(e)

        if progress_callback:
            progress_callback(100, "Audit complete")

        return results

    def _compile_recommendations(self, results):
        """Compile security recommendations based on findings"""
        recommendations = []

        # From risk assessment
        risk = results.get('risk_assessment', {})
        if risk.get('risk_level') == 'Weak':
            recommendations.append("URGENT: Implement multiple security layers (headers, rate limiting, MFA)")
        elif risk.get('risk_level') == 'Medium':
            recommendations.append("Improve security posture with additional protections")

        # Specific recommendations
        checks = results.get('checks', {})

        # Headers
        headers = checks.get('headers', {})
        if headers.get('missing'):
            recommendations.append("Add missing security headers: " + ", ".join([h.split(":")[0] for h in headers['missing'][:3]]))

        # Rate limiting
        rate_limit = checks.get('rate_limiting', {})
        if not rate_limit.get('detected'):
            recommendations.append("Implement rate limiting to prevent brute force attacks")

        # CAPTCHA
        captcha = checks.get('captcha', {})
        if not captcha.get('detected'):
            recommendations.append("Consider adding CAPTCHA for additional protection against automated attacks")

        # MFA
        mfa = checks.get('mfa', {})
        if not mfa.get('detected'):
            recommendations.append("Implement Multi-Factor Authentication (MFA) for enhanced security")

        # Cookies
        cookies = checks.get('cookies', {})
        if cookies.get('insecure'):
            recommendations.append("Secure authentication cookies with proper flags (Secure, HttpOnly, SameSite)")

        return recommendations

    def export_report(self, results, format_type='html'):
        """Export audit results to file"""
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f"audit_report_{timestamp}.{format_type}"

        if format_type == 'html':
            content = self._generate_html_report(results)
        elif format_type == 'txt':
            content = self._generate_txt_report(results)
        elif format_type == 'json':
            content = json.dumps(results, indent=2)
        else:
            raise ValueError("Unsupported format")

        with open(filename, 'w', encoding='utf-8') as f:
            f.write(content)

        return filename

    def _generate_html_report(self, results):
        """Generate HTML report"""
        html = f"""
<!DOCTYPE html>
<html>
<head>
    <title>Auth Security Audit Report</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; background: #1a1a1a; color: #ffffff; }}
        .header {{ background: #2a2a2a; padding: 20px; border-radius: 5px; margin-bottom: 20px; }}
        .section {{ background: #2a2a2a; padding: 15px; margin: 10px 0; border-radius: 5px; }}
        .risk-secure {{ color: #4CAF50; }}
        .risk-medium {{ color: #FF9800; }}
        .risk-weak {{ color: #F44336; }}
        .finding {{ background: #333; padding: 10px; margin: 5px 0; border-left: 4px solid #555; }}
        table {{ width: 100%; border-collapse: collapse; }}
        th, td {{ padding: 8px; text-align: left; border-bottom: 1px solid #555; }}
        th {{ background: #333; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>🔒 Auth Security Audit Report</h1>
        <p><strong>Target:</strong> {results['url']}</p>
        <p><strong>Date:</strong> {results['timestamp']}</p>
        <p><strong>Risk Level:</strong> <span class="risk-{results['risk_assessment']['risk_level'].lower()}">{results['risk_assessment']['risk_level']}</span></p>
        <p><strong>Score:</strong> {results['risk_assessment']['score']}/{results['risk_assessment']['max_score']} ({results['risk_assessment']['percentage']:.1f}%)</p>
    </div>

    <div class="section">
        <h2>📊 Risk Assessment</h2>
        <p>Overall security score: {results['risk_assessment']['percentage']:.1f}%</p>
        <h3>Key Findings:</h3>
        <ul>
"""
        for finding in results['risk_assessment']['findings']:
            html += f"<li>{finding}</li>"

        html += """
        </ul>
    </div>

    <div class="section">
        <h2>🛡️ Security Checks</h2>
"""

        # Headers
        headers = results['checks']['headers']
        html += "<h3>Security Headers</h3>"
        if headers['secure']:
            html += "<h4>✅ Secure Headers:</h4><ul>"
            for header in headers['secure']:
                html += f"<li>{header}</li>"
            html += "</ul>"
        if headers['missing']:
            html += "<h4>❌ Missing Headers:</h4><ul>"
            for header in headers['missing']:
                html += f"<li>{header}</li>"
            html += "</ul>"

        # Rate Limiting
        rate_limit = results['checks']['rate_limiting']
        html += f"<h3>Rate Limiting</h3>"
        html += f"<p>Detected: {'✅ Yes' if rate_limit['detected'] else '❌ No'}</p>"
        if rate_limit['evidence']:
            html += "<ul>"
            for evidence in rate_limit['evidence']:
                html += f"<li>{evidence}</li>"
            html += "</ul>"

        # CAPTCHA
        captcha = results['checks']['captcha']
        html += f"<h3>CAPTCHA</h3>"
        html += f"<p>Detected: {'✅ Yes' if captcha['detected'] else '❌ No'}</p>"
        if captcha['type']:
            html += f"<p>Type: {captcha['type']}</p>"

        # MFA
        mfa = results['checks']['mfa']
        html += f"<h3>Multi-Factor Authentication</h3>"
        html += f"<p>Detected: {'✅ Yes' if mfa['detected'] else '❌ No'}</p>"
        if mfa['types']:
            html += f"<p>Types: {', '.join(mfa['types'])}</p>"

        # Cookies
        cookies = results['checks']['cookies']
        html += "<h3>Cookie Security</h3>"
        if cookies['secure']:
            html += f"<p>✅ Secure Cookies: {len(cookies['secure'])}</p>"
        if cookies['insecure']:
            html += f"<p>❌ Insecure Cookies: {len(cookies['insecure'])}</p>"

        html += """
    </div>

    <div class="section">
        <h2>💡 Recommendations</h2>
        <ul>
"""
        for rec in results['recommendations']:
            html += f"<li>{rec}</li>"

        html += """
        </ul>
    </div>
</body>
</html>
"""
        return html

    def _generate_txt_report(self, results):
        """Generate plain text report"""
        txt = f"""AUTH SECURITY AUDIT REPORT
{'='*50}

Target: {results['url']}
Date: {results['timestamp']}
Risk Level: {results['risk_assessment']['risk_level']}
Score: {results['risk_assessment']['score']}/{results['risk_assessment']['max_score']} ({results['risk_assessment']['percentage']:.1f}%)

RISK ASSESSMENT
{'-'*20}
"""
        for finding in results['risk_assessment']['findings']:
            txt += f"- {finding}\n"

        txt += "\nSECURITY CHECKS\n" + "-"*20 + "\n"

        # Headers
        headers = results['checks']['headers']
        txt += "Security Headers:\n"
        for header in headers['secure']:
            txt += f"  ✓ {header}\n"
        for header in headers['missing']:
            txt += f"  ✗ {header}\n"

        # Other checks
        checks = [
            ('Rate Limiting', 'rate_limiting', lambda x: 'Detected' if x['detected'] else 'Not detected'),
            ('CAPTCHA', 'captcha', lambda x: f"Detected ({x['type']})" if x['detected'] else 'Not detected'),
            ('MFA', 'mfa', lambda x: f"Detected ({', '.join(x['types'])})" if x['detected'] else 'Not detected'),
        ]

        for name, key, formatter in checks:
            txt += f"{name}: {formatter(results['checks'][key])}\n"

        txt += "\nRECOMMENDATIONS\n" + "-"*20 + "\n"
        for rec in results['recommendations']:
            txt += f"- {rec}\n"

        return txt