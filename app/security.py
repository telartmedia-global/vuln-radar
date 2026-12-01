"""Outbound URL validation to keep the collector from becoming an SSRF gadget."""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse

BLOCKED_HOSTS = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "instance-data",
}
BLOCKED_SUFFIXES = (".local", ".internal", ".localhost", ".home.arpa", ".lan", ".localdomain")


class UnsafeURLError(ValueError):
    pass


def _ensure_public_ip(host: str) -> None:
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise UnsafeURLError("host tidak dapat di-resolve: %s" % host) from exc
    addresses = {info[4][0] for info in infos}
    if not addresses:
        raise UnsafeURLError("host tidak memiliki alamat IP")
    for raw in addresses:
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError as exc:
            raise UnsafeURLError("alamat IP tidak valid: %s" % raw) from exc
        if not ip.is_global:
            raise UnsafeURLError(
                "alamat %s bersifat privat/internal; set ALLOW_PRIVATE_FEEDS=true "
                "hanya bila Anda sengaja memakai feed internal" % raw
            )


def validate_feed_url(raw_url: str, allow_private: bool = False) -> str:
    url = (raw_url or "").strip()
    if not url:
        raise UnsafeURLError("URL feed kosong")
    if len(url) > 1000:
        raise UnsafeURLError("URL feed terlalu panjang")
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        raise UnsafeURLError("URL feed harus memakai http atau https")
    if parsed.username or parsed.password:
        raise UnsafeURLError("URL feed tidak boleh mengandung kredensial")
    try:
        parsed.port  # trigger validation
    except ValueError as exc:
        raise UnsafeURLError("port pada URL tidak valid") from exc

    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise UnsafeURLError("URL feed tidak memiliki host")
    if host in BLOCKED_HOSTS or host.endswith(BLOCKED_SUFFIXES):
        raise UnsafeURLError("host lokal/internal tidak diizinkan")
    if allow_private:
        return url

    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        _ensure_public_ip(host)
    else:
        if not ip.is_global:
            raise UnsafeURLError("alamat IP privat/internal tidak diizinkan")
    return url
