"""Utilidades de red para políticas: redes protegidas y validación de objetivos."""

from __future__ import annotations

import ipaddress
from functools import lru_cache


@lru_cache(maxsize=64)
def _nets(networks: tuple[str, ...]) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    return tuple(ipaddress.ip_network(n) for n in networks)


def is_valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def is_protected_ip(value: str, networks: list[str] | tuple[str, ...]) -> bool:
    """IP interna, reservada o no enrutable: nunca se bloquea de forma automática."""
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return True  # falla cerrada: lo que no es IP válida se trata como protegido
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        return True
    return any(ip in n for n in _nets(tuple(networks)))
