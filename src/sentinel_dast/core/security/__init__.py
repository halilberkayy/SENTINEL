"""Security module initialization."""

from .auth import ROLE_PERMISSIONS, APIKeyManager, AuthenticationManager, Permission, Role, SecurityHeaders, Token, User
from .licensing import (
    DEFENSIVE_MODULES,
    OFFENSIVE_MODULES,
    OFFENSIVE_TOOLS,
    LicenseInfo,
    LicenseManager,
    filter_offensive_modules,
    generate_keypair,
    get_license_manager,
    get_module_tier,
    is_offensive_module,
    issue_license,
    verify_license_token,
)

__all__ = [
    "AuthenticationManager",
    "APIKeyManager",
    "SecurityHeaders",
    "User",
    "Token",
    "Role",
    "Permission",
    "ROLE_PERMISSIONS",
    "DEFENSIVE_MODULES",
    "OFFENSIVE_MODULES",
    "OFFENSIVE_TOOLS",
    "LicenseInfo",
    "LicenseManager",
    "filter_offensive_modules",
    "generate_keypair",
    "get_license_manager",
    "get_module_tier",
    "is_offensive_module",
    "issue_license",
    "verify_license_token",
]
