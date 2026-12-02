#!/usr/bin/env python3
"""Explicitly requested bounded TLS validation using the system CA trust store."""
import datetime as dt
import http.client
import json
import socket
import ssl
import sys
from urllib.parse import urlsplit


def finding(control, result, description, expected, observed, verification, remedy, limit, risk='high'):
    print(json.dumps(dict(id=control, category='tls', risk=risk, result=result,
                          description=description, expected=expected, observed=observed,
                          verification=verification, remediation=remedy, limitations=limit)))


def assess(host, port):
    try:
        context = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=8) as raw:
            with context.wrap_socket(raw, server_hostname=host) as secure:
                certificate = secure.getpeercert()
                protocol = secure.version()
        expiration = dt.datetime.fromtimestamp(ssl.cert_time_to_seconds(certificate['notAfter']), dt.timezone.utc)
        remaining = (expiration - dt.datetime.now(dt.timezone.utc)).total_seconds() / 86400
        finding('TLS-TRUST', 'PASS', 'Endpoint certificate trust and hostname',
                'Valid system-trusted certificate for selected hostname', f'{host}:{port}; {protocol}',
                'TLS handshake with CERT_REQUIRED and hostname verification', 'Maintain certificate renewal',
                'One endpoint/address observed; revocation, provider routing and alternate backends are not assessed')
        finding('TLS-EXPIRY', 'PASS' if remaining > 30 else 'WARN', 'Certificate expiration',
                'More than 30 days remaining', f'{expiration.isoformat()}; {remaining:.1f} days remaining',
                'Validated leaf certificate notAfter', 'Review automatic renewal and renew before expiry',
                'Does not verify renewal automation works')
    except (OSError, ssl.SSLError, ValueError) as exc:
        finding('TLS-TRUST', 'FAIL' if isinstance(exc, ssl.SSLCertVerificationError) else 'UNKNOWN',
                'Endpoint certificate trust and hostname', 'Valid system-trusted certificate',
                type(exc).__name__, 'Bounded TLS handshake with CA and hostname validation',
                'Review reachability, hostname, certificate chain and system trust store',
                'Network or DNS errors are incomplete observations, not proof of an invalid certificate')
    connection = http.client.HTTPConnection(host, 80, timeout=8)
    try:
        connection.request('HEAD', '/', headers={'User-Agent': 'VPSFortify-explicit-tls-audit/0.1'})
        response = connection.getresponse()
        location = response.getheader('Location', '')
        parsed = urlsplit(location)
        ok = response.status in (301, 302, 303, 307, 308) and parsed.scheme == 'https' and parsed.hostname == host
        finding('TLS-REDIRECT', 'PASS' if ok else 'WARN', 'HTTP to HTTPS redirect',
                'Root HEAD request redirects to same-host HTTPS', f'HTTP {response.status}; target_scheme={parsed.scheme}',
                'Bounded HEAD request; redirects not followed', 'Review approved HTTP routing',
                'Only the root route and one hostname are checked; application behavior is not inferred', risk='medium')
    except (OSError, http.client.HTTPException, ValueError) as exc:
        finding('TLS-REDIRECT', 'UNKNOWN', 'HTTP to HTTPS redirect', 'Reviewed HTTP policy', type(exc).__name__,
                'Bounded HEAD request', 'Review whether HTTP should redirect or be blocked',
                'HTTP may intentionally be closed', risk='medium')
    finally:
        connection.close()


if __name__ == '__main__':
    assess(sys.argv[1], int(sys.argv[2]))
