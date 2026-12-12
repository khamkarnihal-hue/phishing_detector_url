"""Transparent heuristic URL risk analyzer. It does not visit submitted websites."""
import ipaddress
import re
from urllib.parse import urlsplit

SHORTENERS = {
    'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'ow.ly',
    'buff.ly', 'cutt.ly', 'rb.gy', 'shorturl.at'
}
SUSPICIOUS_WORDS = {
    'login', 'verify', 'update', 'secure', 'account', 'password', 'banking',
    'signin', 'confirm', 'wallet', 'suspended', 'support', 'billing'
}
SUSPICIOUS_TLDS = {'.zip', '.mov', '.click', '.top', '.xyz', '.work', '.country', '.gq', '.tk'}


def analyze_url(raw_url: str) -> dict:
    raw_url = raw_url.strip()
    if len(raw_url) > 2048:
        raise ValueError('URL is too long (maximum 2048 characters).')
    if any(ch.isspace() for ch in raw_url):
        raise ValueError('URL must not contain spaces.')
    candidate = raw_url if re.match(r'^[a-zA-Z][a-zA-Z0-9+.-]*://', raw_url) else 'http://' + raw_url
    try:
        parts = urlsplit(candidate)
        host = parts.hostname
        # Accessing .port can raise ValueError for malformed ports.
        port = parts.port
    except ValueError:
        raise ValueError('Invalid URL or port number.')
    if parts.scheme.lower() not in {'http', 'https'} or not host:
        raise ValueError('Enter a valid HTTP or HTTPS website URL, such as https://example.com.')
    host = host.lower().rstrip('.')
    if '.' not in host and host != 'localhost':
        raise ValueError('Please enter a complete domain, such as example.com.')

    score = 0
    findings = []
    def flag(points, message):
        nonlocal score
        score += points
        findings.append({'points': points, 'message': message})

    if parts.scheme.lower() != 'https':
        flag(10, 'The URL does not use HTTPS encryption.')
    if '@' in parts.netloc:
        flag(25, 'The address contains @, which can disguise the actual destination.')
    try:
        ipaddress.ip_address(host.strip('[]'))
        flag(25, 'The hostname is an IP address rather than a normal domain name.')
    except ValueError:
        pass
    if 'xn--' in host:
        flag(20, 'The domain contains punycode, which can be used for look-alike domains.')
    if host in SHORTENERS:
        flag(15, 'The domain is a URL-shortening service, which hides the final destination.')
    if len(raw_url) > 100:
        flag(10, 'The URL is unusually long.')
    if len(host) > 50:
        flag(10, 'The hostname is unusually long.')
    labels = host.split('.')
    if len(labels) >= 5:
        flag(10, 'The hostname has many subdomains.')
    if port is not None and port not in {80, 443}:
        flag(10, 'The URL uses a non-standard web port.')
    lowered = (host + parts.path + '?' + parts.query).lower()
    matched = sorted(word for word in SUSPICIOUS_WORDS if word in lowered)
    if matched:
        flag(min(20, 5 * len(matched)), 'Contains potentially deceptive terms: ' + ', '.join(matched[:5]) + '.')
    if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
        flag(10, 'The domain uses a TLD that is sometimes abused; this alone does not prove fraud.')
    if parts.scheme.lower() == 'https' and score == 0:
        findings.append({'points': 0, 'message': 'No obvious warning signs were found by these basic checks.'})

    score = min(score, 100)
    if score >= 50:
        verdict, level = 'High Risk', 'high'
    elif score >= 25:
        verdict, level = 'Suspicious', 'medium'
    else:
        verdict, level = 'No obvious warning signs', 'low'

    return {
        'input_url': raw_url,
        'normalized_url': candidate,
        'domain': host,
        'risk_score': score,
        'verdict': verdict,
        'level': level,
        'findings': findings,
        'disclaimer': 'This is an educational heuristic check, not a definitive safety verdict. A low score does not guarantee that a website is safe.'
    }
