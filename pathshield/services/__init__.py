"""Services module for PathShield."""

from pathshield.services.base import BaseServicePlugin, ServiceEscalationPath
from pathshield.services.ec2 import EC2ServicePlugin
from pathshield.services.lambda_service import LambdaServicePlugin
from pathshield.services.s3 import S3ServicePlugin
from pathshield.services.kms import KMSServicePlugin

__all__ = [
    "BaseServicePlugin",
    "ServiceEscalationPath",
    "EC2ServicePlugin",
    "LambdaServicePlugin",
    "S3ServicePlugin",
    "KMSServicePlugin",
]
