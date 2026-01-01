import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse
import re
from ..utils.logger import Logger

class LoginDetector:
    """Detects and analyzes login pages"""

    def __init__(self, logger=None):
        self.logger = logger or Logger().get_logger()
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'AuthSecurityAudit/1.0 (Defensive Security Tool)'
        })

    def is_login_page(self, url, html_content=None):
        """Determine if a page is a login page"""
        try:
            if not html_content:
                response = self.session.get(url, timeout=10, allow_redirects=True)
                response.raise_for_status()
                html_content = response.text

            soup = BeautifulSoup(html_content, 'lxml')

            # Common login indicators
            login_indicators = [
                # Form elements
                soup.find('form', {'action': re.compile(r'login|auth|signin', re.I)}),
                soup.find('input', {'type': 'password'}),
                soup.find('input', {'name': re.compile(r'password|pwd|pass', re.I)}),
                soup.find('input', {'name': re.compile(r'username|user|email', re.I)}),

                # Text content
                re.search(r'login|sign.?in|log.?in', html_content, re.I),
                re.search(r'username|password|credential', html_content, re.I),

                # Page title
                soup.find('title', string=re.compile(r'login|sign.?in|auth', re.I)),

                # Meta description
                soup.find('meta', {'name': 'description', 'content': re.compile(r'login|auth', re.I)})
            ]

            # Count positive indicators
            score = sum(1 for indicator in login_indicators if indicator)

            self.logger.info(f"Login page detection score for {url}: {score}")

            return score >= 3  # Require at least 3 indicators

        except Exception as e:
            self.logger.error(f"Error detecting login page: {str(e)}")
            return False

    def find_login_urls(self, base_url, max_pages=10):
        """Find potential login URLs on a domain"""
        login_urls = []
        visited = set()
        to_visit = [base_url]

        try:
            while to_visit and len(login_urls) < max_pages:
                current_url = to_visit.pop(0)
                if current_url in visited:
                    continue
                visited.add(current_url)

                try:
                    response = self.session.get(current_url, timeout=10)
                    response.raise_for_status()

                    if self.is_login_page(current_url, response.text):
                        login_urls.append(current_url)

                    # Find links to other pages
                    soup = BeautifulSoup(response.text, 'lxml')
                    for link in soup.find_all('a', href=True):
                        href = link['href']
                        full_url = urljoin(current_url, href)

                        # Stay within same domain
                        if urlparse(full_url).netloc == urlparse(base_url).netloc:
                            if full_url not in visited and full_url not in to_visit:
                                to_visit.append(full_url)

                except requests.RequestException as e:
                    self.logger.warning(f"Failed to access {current_url}: {str(e)}")
                    continue

        except Exception as e:
            self.logger.error(f"Error finding login URLs: {str(e)}")

        return login_urls