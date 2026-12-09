import requests

from secpipe import enrichment


class FakeResponse:
    def __init__(self, payload, status=200):
        self._payload = payload
        self.status_code = status

    def json(self):
        return self._payload

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"HTTP {self.status_code}")


class FakeSession:
    def __init__(self, routes):
        self.routes = routes
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        for prefix, response in self.routes.items():
            if url.startswith(prefix):
                if isinstance(response, Exception):
                    raise response
                return response
        raise AssertionError(f"unexpected URL {url}")


ABUSE_OK = FakeResponse({"data": {"abuseConfidenceScore": 100, "countryCode": "DE",
                                  "isp": "Example Hosting", "isTor": True}})
IP_API_OK = FakeResponse({"status": "success", "countryCode": "RU", "isp": "Cloud LLC",
                          "proxy": False, "hosting": True})


def test_uses_abuseipdb_v2_check_endpoint_with_key_header():
    session = FakeSession({enrichment.ABUSEIPDB_URL: ABUSE_OK})
    rep = enrichment.lookup(session, "185.220.101.42", "secret", use_fallback=True)
    assert rep.source == "abuseipdb" and rep.abuse_score == 100 and rep.is_tor is True
    url, kwargs = session.calls[0]
    assert url == "https://api.abuseipdb.com/api/v2/check"
    assert kwargs["headers"]["Key"] == "secret"
    assert kwargs["params"]["ipAddress"] == "185.220.101.42"


def test_falls_back_to_ip_api_when_abuseipdb_fails():
    session = FakeSession({
        enrichment.ABUSEIPDB_URL: FakeResponse({"errors": []}, status=429),
        "http://ip-api.com/json/": IP_API_OK,
    })
    rep = enrichment.lookup(session, "45.155.205.99", "secret", use_fallback=True)
    assert rep.source == "ip-api" and rep.is_hosting is True


def test_no_key_goes_straight_to_fallback():
    session = FakeSession({"http://ip-api.com/json/": IP_API_OK})
    rep = enrichment.lookup(session, "45.155.205.99", None, use_fallback=True)
    assert rep.source == "ip-api"
    assert len(session.calls) == 1


def test_all_sources_down_returns_none():
    session = FakeSession({"http://ip-api.com/json/": requests.ConnectionError("dns")})
    assert enrichment.lookup(session, "45.155.205.99", None, use_fallback=True) is None


def test_private_and_reserved_ips_are_not_public():
    for ip in ["10.0.1.15", "192.168.1.1", "172.16.0.8", "127.0.0.1", "203.0.113.5", "not-an-ip"]:
        assert not enrichment.is_public(ip)
    assert enrichment.is_public("185.220.101.42")
