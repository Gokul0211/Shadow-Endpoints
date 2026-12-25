"""
Scope and credential isolation.

A scan has a *target* (the URL given on the command line). Two separate rules follow from it:

  1. The HTTP session and injected authentication headers are restricted to the target origin.
     Scope extensions grant asset access only.
  2. With --scope-strict, requests to any other host are not sent at all (HttpClient raises OutOfScope; the
     browser aborts them). Without it they are still allowed (public scripts and sibling resources are read by
     many scans) but go out without credentials.
"""
import urllib.parse

CREDENTIAL_HEADERS = frozenset({
    'authorization', 'proxy-authorization', 'cookie', 'x-api-key', 'x-auth-token', 'x-access-token',
    'x-csrf-token', 'x-csrftoken', 'x-xsrf-token',
})


class OutOfScope(Exception):
    """A request to a host outside the declared scope was refused (--scope-strict)."""


def _host(url):
    try:
        return (urllib.parse.urlparse(url).hostname or '').lower()
    except ValueError:
        return ''


def origin(url):
    try:
        p = urllib.parse.urlsplit(url)
        if p.scheme not in ('https', 'http') or not p.hostname or p.username is not None:
            return None
        return p.scheme, p.hostname, p.port if p.port is not None else (443 if p.scheme == 'https' else 80)
    except ValueError:
        return None


class Scope:
    def __init__(self, target, extra_hosts=(), strict=False):
        self.target = target
        self.strict = bool(strict)
        self.extra = set()
        for h in extra_hosts or ():
            self.add(h)
        self.blocked = 0
        self.credentials_withheld = 0

    def add(self, host_or_url):
        """Allow a host (or the host of a URL) as first-party."""
        h = _host(host_or_url if '://' in host_or_url else '//' + host_or_url).strip('.')
        if h:
            self.extra.add(h)

    def first_party(self, url):
        h = _host(url)
        if not h:
            return False
        if h == _host(self.target):
            return True
        return any(h == e or h.endswith('.' + e) for e in self.extra)

    def allows(self, url):
        """May a request to this URL be sent at all?"""
        if not self.strict:
            return True
        scheme = urllib.parse.urlparse(url).scheme
        if scheme not in ('http', 'https', 'ws', 'wss'):
            return True
        return self.first_party(url)

    def credentials_ok(self, url):
        dest = origin(url)
        return dest is not None and dest == origin(self.target)

    def safe_headers(self, headers):
        """A copy of `headers` without credential-bearing entries."""
        return {k: v for k, v in (headers or {}).items() if k.lower() not in CREDENTIAL_HEADERS}

    def summary(self):
        return {'target_host': _host(self.target), 'extra_hosts': sorted(self.extra), 'strict': self.strict,
                'requests_blocked': self.blocked, 'requests_sent_without_credentials': self.credentials_withheld}
