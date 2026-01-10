"""IAM module for PathShield."""

from pathshield.iam.analyzer import (
    IAMAnalyzer,
    IAMGraph,
    IAMPrincipal,
    Permission,
    TrustRelationship,
    EscalationPath,
    PrincipalType,
)

__all__ = [
    "IAMAnalyzer",
    "IAMGraph",
    "IAMPrincipal",
    "Permission",
    "TrustRelationship",
    "EscalationPath",
    "PrincipalType",
]

