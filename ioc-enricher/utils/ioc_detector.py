import re
from enum import Enum
from urllib.parse import urlparse


class IOCType(Enum):
    IPV4 = "IPv4"
    MD5 = "MD5 Hash"
    SHA1 = "SHA1 Hash"
    SHA256 = "SHA256 Hash"
    URL = "URL"
    UNKNOWN = "Unknown"


def detect_ioc_type(ioc: str) -> IOCType:
    """Detect the IOC type from its format."""
    value = ioc.strip()

    # URL — must begin with http:// or https://
    if re.match(r"^https?://", value, re.IGNORECASE):
        try:
            parsed = urlparse(value)
            if parsed.netloc:
                return IOCType.URL
        except Exception:
            pass

    # IPv4
    ipv4_match = re.fullmatch(r"(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})", value)
    if ipv4_match:
        if all(0 <= int(g) <= 255 for g in ipv4_match.groups()):
            return IOCType.IPV4

    # Hex hashes — exact length
    if re.fullmatch(r"[a-fA-F0-9]+", value):
        match len(value):
            case 32:
                return IOCType.MD5
            case 40:
                return IOCType.SHA1
            case 64:
                return IOCType.SHA256

    return IOCType.UNKNOWN


def is_ip(ioc_type: IOCType) -> bool:
    return ioc_type == IOCType.IPV4


def is_hash(ioc_type: IOCType) -> bool:
    return ioc_type in (IOCType.MD5, IOCType.SHA1, IOCType.SHA256)


def is_url(ioc_type: IOCType) -> bool:
    return ioc_type == IOCType.URL


def extract_domain(url: str) -> str:
    """Extract the hostname from a URL string."""
    try:
        return urlparse(url).netloc.lower()
    except Exception:
        return ""
