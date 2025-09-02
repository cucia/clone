### 1. server/domain_clone_detection/__init__.py

"""
Domain Clone Detection Module for Auto Sentry
A specialized module for detecting similar domain names that could be used for phishing or impersonation.
"""

from .domain_clone_detection import DomainCloneDetector, scan_for_domain_clones
from .api import domain_clone_bp, register_domain_clone_routes

__version__ = "1.0.0"
__author__ = "Auto Sentry Team"
__description__ = "Domain clone detection focusing on typosquatting and homograph attacks"

# Export main classes and functions
__all__ = [
    'DomainCloneDetector',
    'scan_for_domain_clones',
    'domain_clone_bp',
    'register_domain_clone_routes'
]
