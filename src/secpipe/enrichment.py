"""Threat-intel enrichment for IPs that triggered brute-force alerts.

Order of sources:
  1. AbuseIPDB v2 /check (needs ABUSEIPDB_API_KEY)
  2. ip-api.com (free tier, geolocation + proxy/hosting flags), optional

Results are cached in `ip_reputation` for REPUTATION_TTL_HOURS. A lookup
failure never fails the pipeline: the IP is simply retried on the next run.
"""

from __future__ import annotations

import ipaddress
import logging
from dataclasses import dataclass

import requests
from psycopg2.extensions import connection as PgConnection
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

log = logging.getLogger(__name__)

ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
# The free ip-api.com tier is HTTP only; no API key or user data is sent to it.
IP_API_URL = "http://ip-api.com/json/{ip}"
IP_API_FIELDS = "status,message,countryCode,isp,proxy,hosting"


@dataclass(frozen=True)
class Reputation:
    ip: str
    source: str
    abuse_score: int | None = None
    country: str | None = None
    isp: str | None = None
    is_tor: bool | None = None
    is_proxy: bool | None = None
    is_hosting: bool | None = None


def make_session() -> requests.Session:
    session = requests.Session()
    retry = Retry(total=3, backoff_factor=0.5, status_forcelist=(429, 500, 502, 503, 504),
                  allowed_methods=("GET",))
    adapter = HTTPAdapter(max_retries=retry)
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    return session


def is_public(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def query_abuseipdb(session: requests.Session, ip: str, api_key: str) -> Reputation:
    resp = session.get(
        ABUSEIPDB_URL,
        headers={"Key": api_key, "Accept": "application/json"},
        params={"ipAddress": ip, "maxAgeInDays": 90},
        timeout=10,
    )
    resp.raise_for_status()
    data = resp.json()["data"]
    return Reputation(
        ip=ip,
        source="abuseipdb",
        abuse_score=data.get("abuseConfidenceScore"),
        country=data.get("countryCode"),
        isp=data.get("isp"),
        is_tor=data.get("isTor"),
    )


def query_ip_api(session: requests.Session, ip: str) -> Reputation:
    resp = session.get(IP_API_URL.format(ip=ip), params={"fields": IP_API_FIELDS}, timeout=10)
    resp.raise_for_status()
    data = resp.json()
    if data.get("status") != "success":
        raise RuntimeError(f"ip-api error: {data.get('message', 'unknown')}")
    return Reputation(
        ip=ip,
        source="ip-api",
        country=data.get("countryCode"),
        isp=data.get("isp"),
        is_proxy=data.get("proxy"),
        is_hosting=data.get("hosting"),
    )


def lookup(session: requests.Session, ip: str, api_key: str | None, use_fallback: bool) -> Reputation | None:
    if api_key:
        try:
            return query_abuseipdb(session, ip, api_key)
        except (requests.RequestException, KeyError, ValueError) as exc:
            log.warning("AbuseIPDB lookup failed for %s: %s", ip, exc)
    if use_fallback:
        try:
            return query_ip_api(session, ip)
        except (requests.RequestException, RuntimeError, ValueError) as exc:
            log.warning("ip-api lookup failed for %s: %s", ip, exc)
    return None


def ips_needing_lookup(conn: PgConnection, ttl_hours: int) -> list[str]:
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT DISTINCT a.entity
            FROM alerts a
            LEFT JOIN ip_reputation r ON host(r.ip) = a.entity
            WHERE a.alert_type = 'ssh_brute_force'
              AND (r.ip IS NULL OR r.checked_at < now() - make_interval(hours => %s))
            ORDER BY a.entity
            """,
            (ttl_hours,),
        )
        return [row[0] for row in cur.fetchall()]


def save(conn: PgConnection, rep: Reputation) -> None:
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO ip_reputation (ip, source, abuse_score, country, isp, is_tor, is_proxy, is_hosting, checked_at)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, now())
            ON CONFLICT (ip) DO UPDATE
               SET source = EXCLUDED.source, abuse_score = EXCLUDED.abuse_score,
                   country = EXCLUDED.country, isp = EXCLUDED.isp, is_tor = EXCLUDED.is_tor,
                   is_proxy = EXCLUDED.is_proxy, is_hosting = EXCLUDED.is_hosting,
                   checked_at = now()
            """,
            (rep.ip, rep.source, rep.abuse_score, rep.country, rep.isp,
             rep.is_tor, rep.is_proxy, rep.is_hosting),
        )


def enrich_alert_ips(conn: PgConnection, api_key: str | None, use_fallback: bool, ttl_hours: int,
                     session: requests.Session | None = None) -> int:
    session = session or make_session()
    enriched = 0
    for ip in ips_needing_lookup(conn, ttl_hours):
        if not is_public(ip):
            save(conn, Reputation(ip=ip, source="internal", country="LAN", isp="Private network"))
            enriched += 1
            continue
        rep = lookup(session, ip, api_key, use_fallback)
        if rep is not None:
            save(conn, rep)
            enriched += 1
    return enriched
