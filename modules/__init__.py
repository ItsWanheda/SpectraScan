"""
SpectraScan module registry.

Protocol enumerators are loaded lazily so importing a focused package such as
modules.topology does not require every optional protocol dependency.
Use from modules import smb_enum or from modules import * for the
legacy module access pattern.
"""
from importlib import import_module

__all__ = [
    "smb_enum", "snmp_enum", "ldap_enum", "rdp_enum", "smtp_enum",
    "dns_zone", "nfs_enum", "vnc_enum", "redis_enum", "mongodb_enum",
    "sip_enum", "rtsp_enum", "database_enum", "network_services",
    "web_enumerator", "darkweb", "models",
]


def __getattr__(name):
    if name not in __all__:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module = import_module(f".{name}", __name__)
    globals()[name] = module
    return module


def __dir__():
    return sorted(set(globals()) | set(__all__))
