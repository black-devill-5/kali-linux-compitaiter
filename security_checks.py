import requests
from bs4 import BeautifulSoup
import time
import re
from urllib.parse import urlparse
from ..utils.logger import Logger

class SecurityChecks:
    """Performs defensive security checks on authentication systems"""

    BLOCKED_DOMAINS = [
        'google.com', 'facebook.com', 'twitter.com', 'instagram.com',
        'amazon.com', 'microsoft.com', 'apple.com', 'paypal.com',
        'bankofamerica.com', 'chase.com', 'wellsfargo.com',
        'gov', 'mil', 'edu'  # Block government, military, educational domains
    ]

    def __init__(self, logger=None):
        self.logger = logger or Logger().get_logger()
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'AuthSecurityAudit/1.0 (Defensive Security Tool)'
        })

    def is_domain_blocked(self, url):
        """Check if domain is in blocklist"""
        domain = urlparse(url).netloc.lower()
        for blocked in self.BLOCKED_DOMAINS:
            if blocked in domain:
                return True
        return False

    def check_security_headers(self, url):
        """Analyze security headers"""
        headers_info = {
            'secure': [],
            'warnings': [],
            'missing': []
        }

        try:
            response = self.session.get(url, timeout=10)
            headers = response.headers

            # Check for security headers
            security_headers = {
                'Strict-Transport-Security': 'HSTS protection',
                'X-Frame-Options': 'Clickjacking protection',
                'X-Content-Type-Options': 'MIME sniffing protection',
                'Content-Security-Policy': 'XSS protection',
                'X-XSS-Protection': 'XSS protection',
                'Referrer-Policy': 'Referrer leakage protection'
            }

            for header, description in security_headers.items():
                if header in headers:
                    headers_info['secure'].append(f"{header}: {description}")
                else:
                    headers_info['missing'].append(f"Missing {header}: {description}")

            # Check HTTPS
            if not url.startswith('https'):
                headers_info['warnings'].append("Not using HTTPS")

        except Exception as e:
            self.logger.error(f"Error checking security headers: {str(e)}")
            headers_info['warnings'].append(f"Could not check headers: {str(e)}")

        return headers_info

    def check_rate_limiting(self, url, max_attempts=5):
        """Test for rate limiting (safe, limited attempts)"""
        rate_limit_info = {
            'detected': False,
            'evidence': [],
            'recommendations': []
        }

        try:
            base_time = time.time()
            responses = []

            for i in range(max_attempts):
                start_time = time.time()
                try:
                    response = self.session.get(url, timeout=10)
                    end_time = time.time()
                    responses.append({
                        'status': response.status_code,
                        'time': end_time - start_time,
                        'headers': dict(response.headers)
                    })
                    time.sleep(1)  # Polite delay
                except Exception as e:
                    responses.append({'error': str(e)})
                    time.sleep(1)

            # Analyze responses for rate limiting indicators
            status_codes = [r.get('status', 0) for r in responses if 'status' in r]
            times = [r.get('time', 0) for r in responses if 'time' in r]

            # Check for 429 (Too Many Requests)
            if 429 in status_codes:
                rate_limit_info['detected'] = True
                rate_limit_info['evidence'].append("HTTP 429 status code detected")

            # Check for increasing response times
            if len(times) > 2:
                avg_first_half = sum(times[:len(times)//2]) / len(times[:len(times)//2])
                avg_second_half = sum(times[len(times)//2:]) / len(times[len(times)//2:])
                if avg_second_half > avg_first_half * 1.5:
                    rate_limit_info['detected'] = True
                    rate_limit_info['evidence'].append("Increasing response times detected")

            # Check for rate limit headers
            for response in responses:
                headers = response.get('headers', {})
                rate_headers = ['X-RateLimit-Remaining', 'X-RateLimit-Reset', 'Retry-After']
                for header in rate_headers:
                    if header in headers:
                        rate_limit_info['detected'] = True
                        rate_limit_info['evidence'].append(f"Rate limit header found: {header}")

            if not rate_limit_info['detected']:
                rate_limit_info['recommendations'].append("Consider implementing rate limiting")

        except Exception as e:
            self.logger.error(f"Error checking rate limiting: {str(e)}")

        return rate_limit_info

    def check_captcha_presence(self, url):
        """Detect CAPTCHA presence"""
        captcha_info = {
            'detected': False,
            'type': None,
            'evidence': []
        }

        try:
            response = self.session.get(url, timeout=10)
            html_content = response.text.lower()

            # Common CAPTCHA indicators
            captcha_patterns = {
                'recaptcha': [
                    'recaptcha', 'g-recaptcha', 'recaptcha/api',
                    'google.com/recaptcha'
                ],
                'hcaptcha': [
                    'hcaptcha', 'h-captcha', 'hcaptcha.com'
                ],
                'cloudflare': [
                    'cf-browser-verification', 'challenge-platform'
                ],
                'generic': [
                    'captcha', 'verification', 'prove you are human'
                ]
            }

            for captcha_type, patterns in captcha_patterns.items():
                for pattern in patterns:
                    if pattern in html_content:
                        captcha_info['detected'] = True
                        captcha_info['type'] = captcha_type
                        captcha_info['evidence'].append(f"Found {captcha_type} indicator: {pattern}")
                        break
                if captcha_info['detected']:
                    break

        except Exception as e:
            self.logger.error(f"Error checking CAPTCHA: {str(e)}")

        return captcha_info

    def check_mfa_indicators(self, url):
        """Detect MFA/OTP indicators"""
        mfa_info = {
            'detected': False,
            'types': [],
            'evidence': []
        }

        try:
            response = self.session.get(url, timeout=10)
            html_content = response.text.lower()

            # MFA indicators
            mfa_patterns = {
                'totp': ['totp', 'time-based', 'authenticator app'],
                'sms': ['sms', 'text message', 'phone number'],
                'email': ['email verification', 'email code'],
                'hardware': ['security key', 'yubi', 'fido', 'webauthn'],
                'backup_codes': ['backup code', 'recovery code']
            }

            for mfa_type, patterns in mfa_patterns.items():
                for pattern in patterns:
                    if pattern in html_content:
                        mfa_info['detected'] = True
                        if mfa_type not in mfa_info['types']:
                            mfa_info['types'].append(mfa_type)
                        mfa_info['evidence'].append(f"Found {mfa_type} indicator: {pattern}")

        except Exception as e:
            self.logger.error(f"Error checking MFA: {str(e)}")

        return mfa_info

    def check_cookie_security(self, url):
        """Analyze cookie security flags"""
        cookie_info = {
            'secure': [],
            'insecure': [],
            'recommendations': []
        }

        try:
            response = self.session.get(url, timeout=10)
            cookies = response.cookies

            for cookie in cookies:
                cookie_details = {
                    'name': cookie.name,
                    'secure': cookie.secure,
                    'httponly': cookie.has_nonstandard_attr('HttpOnly') or cookie.has_nonstandard_attr('httponly'),
                    'samesite': cookie.get_nonstandard_attr('SameSite') or cookie.get_nonstandard_attr('samesite')
                }

                issues = []
                if not cookie_details['secure']:
                    issues.append('Missing Secure flag')
                if not cookie_details['httponly']:
                    issues.append('Missing HttpOnly flag')
                if not cookie_details['samesite']:
                    issues.append('Missing SameSite attribute')

                if issues:
                    cookie_info['insecure'].append({
                        'name': cookie.name,
                        'issues': issues
                    })
                else:
                    cookie_info['secure'].append(cookie.name)

            if cookie_info['insecure']:
                cookie_info['recommendations'].append("Set Secure, HttpOnly, and SameSite flags on cookies")

        except Exception as e:
            self.logger.error(f"Error checking cookies: {str(e)}")

        return cookie_info

    def analyze_response_times(self, url, samples=5):
        """Analyze response times for potential timing attacks"""
        timing_info = {
            'average_time': 0,
            'variance': 0,
            'recommendations': []
        }

        try:
            times = []
            for _ in range(samples):
                start = time.time()
                self.session.get(url, timeout=10)
                end = time.time()
                times.append(end - start)
                time.sleep(1)  # Polite delay

            if times:
                timing_info['average_time'] = sum(times) / len(times)
                variance = sum((t - timing_info['average_time']) ** 2 for t in times) / len(times)
                timing_info['variance'] = variance ** 0.5  # Standard deviation

                # Check for concerning timing variance
                if timing_info['variance'] > timing_info['average_time'] * 0.5:
                    timing_info['recommendations'].append("High response time variance detected - check for timing leaks")

        except Exception as e:
            self.logger.error(f"Error analyzing response times: {str(e)}")

        return timing_info

    def calculate_risk_score(self, checks_results):
        """Calculate overall risk score based on OWASP guidelines"""
        score = 0
        max_score = 100
        findings = []

        # Security headers (30 points)
        headers = checks_results.get('headers', {})
        secure_headers = len(headers.get('secure', []))
        missing_headers = len(headers.get('missing', []))
        score += min(secure_headers * 5, 30)  # 5 points per secure header, max 30
        if missing_headers > 0:
            findings.append(f"Missing {missing_headers} security headers")

        # Rate limiting (20 points)
        rate_limit = checks_results.get('rate_limiting', {})
        if rate_limit.get('detected'):
            score += 20
        else:
            findings.append("No rate limiting detected")

        # CAPTCHA (15 points)
        captcha = checks_results.get('captcha', {})
        if captcha.get('detected'):
            score += 15
        else:
            findings.append("No CAPTCHA detected")

        # MFA (15 points)
        mfa = checks_results.get('mfa', {})
        if mfa.get('detected'):
            score += 15
        else:
            findings.append("No MFA indicators detected")

        # Cookies (10 points)
        cookies = checks_results.get('cookies', {})
        secure_cookies = len(cookies.get('secure', []))
        insecure_cookies = len(cookies.get('insecure', []))
        if insecure_cookies == 0 and secure_cookies > 0:
            score += 10
        elif insecure_cookies > 0:
            findings.append(f"{insecure_cookies} insecure cookies found")

        # Timing (10 points)
        timing = checks_results.get('timing', {})
        if timing.get('variance', 0) < timing.get('average_time', 1) * 0.3:
            score += 10
        else:
            findings.append("Potential timing attack vulnerability")

        # Determine risk level
        if score >= 80:
            risk_level = 'Secure'
        elif score >= 60:
            risk_level = 'Medium'
        else:
            risk_level = 'Weak'

        return {
            'score': score,
            'max_score': max_score,
            'risk_level': risk_level,
            'findings': findings,
            'percentage': (score / max_score) * 100
        }