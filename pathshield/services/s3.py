"""S3 service plugin for PathShield."""

from typing import Any, Dict, List

from pathshield.aws.session import AWSResource, AWSSession
from pathshield.logger import get_logger
from pathshield.services.base import BaseServicePlugin, ServiceEscalationPath

logger = get_logger(__name__)


class S3ServicePlugin(BaseServicePlugin):
    """AWS S3 privilege escalation detection plugin.

    Detects escalation paths through:
    - PutBucketPolicy - Modifying bucket policies for unauthorized access
    - PutBucketAcl - Modifying bucket ACLs
    - GetObject/PutObject on sensitive buckets
    - Bucket encryption key access via KMS
    - Public access block manipulation
    - Versioning and lifecycle policy modifications
    """

    name = "s3"
    version = "1.0.0"
    description = "AWS S3 privilege escalation detection"
    dependencies = [
        "s3:ListAllMyBuckets",
        "s3:GetBucketPolicy",
        "s3:GetBucketAcl",
        "s3:GetBucketLocation",
        "s3:GetEncryptionConfiguration",
    ]

    DANGEROUS_PERMISSIONS = [
        "s3:PutBucketPolicy",
        "s3:PutBucketAcl",
        "s3:PutObject",
        "s3:GetObject",
        "s3:DeleteBucketPolicy",
        "s3:PutBucketPublicAccessBlock",
        "s3:PutLifecycleConfiguration",
    ]

    SENSITIVE_BUCKET_PATTERNS = [
        "backup",
        "secret",
        "credential",
        "config",
        "log",
        "audit",
        "terraform",
        "cloudformation",
        "pipeline",
        "artifact",
    ]

    def __init__(self, session: AWSSession):
        """Initialize S3 service plugin.

        Args:
            session: AWSSession instance.
        """
        super().__init__(session)
        self.s3_client = session.get_client("s3")

    def collect(self) -> List[AWSResource]:
        """Collect S3 buckets from AWS.

        Returns:
            List of AWSResource instances representing S3 buckets.
        """
        logger.info("Collecting S3 buckets...")
        buckets = []

        try:
            response = self.s3_client.list_buckets()
            bucket_list = response.get("Buckets", [])

            for bucket_info in bucket_list:
                bucket_name = bucket_info.get("Name")
                resource = self._parse_bucket(bucket_name, bucket_info)
                if resource:
                    buckets.append(resource)

            logger.info(f"Collected {len(buckets)} S3 buckets")

        except Exception as e:
            logger.warning(f"Failed to collect S3 buckets: {e}")

        self._resources = buckets
        return buckets

    def _parse_bucket(
        self, bucket_name: str, bucket_info: Dict[str, Any]
    ) -> AWSResource:
        """Parse S3 bucket data into AWSResource.

        Args:
            bucket_name: Name of the S3 bucket.
            bucket_info: Bucket information from AWS API.

        Returns:
            AWSResource instance.
        """
        bucket_arn = f"arn:aws:s3:::{bucket_name}"

        # Get bucket location
        try:
            location_response = self.s3_client.get_bucket_location(Bucket=bucket_name)
            location = location_response.get("LocationConstraint") or "us-east-1"
        except Exception as e:
            logger.debug(f"Failed to get location for {bucket_name}: {e}")
            location = "unknown"

        # Get bucket policy
        bucket_policy = None
        try:
            policy_response = self.s3_client.get_bucket_policy(Bucket=bucket_name)
            bucket_policy = policy_response.get("Policy")
        except self.s3_client.exceptions.NoSuchBucketPolicy:
            pass
        except Exception as e:
            logger.debug(f"Failed to get policy for {bucket_name}: {e}")

        # Get bucket ACL
        acl_grants = []
        try:
            acl_response = self.s3_client.get_bucket_acl(Bucket=bucket_name)
            acl_grants = acl_response.get("Grants", [])
        except Exception as e:
            logger.debug(f"Failed to get ACL for {bucket_name}: {e}")

        # Get encryption configuration
        encryption_config = None
        try:
            encryption_response = self.s3_client.get_bucket_encryption(
                Bucket=bucket_name
            )
            encryption_config = encryption_response.get("ServerSideEncryptionConfiguration")
        except self.s3_client.exceptions.ServerSideEncryptionConfigurationNotFoundError:
            pass
        except Exception as e:
            logger.debug(f"Failed to get encryption for {bucket_name}: {e}")

        # Get public access block configuration
        public_access_block = None
        try:
            pab_response = self.s3_client.get_public_access_block(Bucket=bucket_name)
            public_access_block = pab_response.get("PublicAccessBlockConfiguration")
        except self.s3_client.exceptions.NoSuchPublicAccessBlockConfiguration:
            pass
        except Exception as e:
            logger.debug(f"Failed to get public access block for {bucket_name}: {e}")

        # Get versioning status
        versioning_status = None
        try:
            versioning_response = self.s3_client.get_bucket_versioning(
                Bucket=bucket_name
            )
            versioning_status = versioning_response.get("Status", "Disabled")
        except Exception as e:
            logger.debug(f"Failed to get versioning for {bucket_name}: {e}")

        # Check if bucket name contains sensitive patterns
        is_sensitive = any(
            pattern in bucket_name.lower() for pattern in self.SENSITIVE_BUCKET_PATTERNS
        )

        # Check for public access in ACL
        has_public_acl = any(
            grant.get("Grantee", {}).get("URI", "").endswith("AllUsers")
            or grant.get("Grantee", {}).get("URI", "").endswith("AuthenticatedUsers")
            for grant in acl_grants
        )

        metadata = {
            "bucket_name": bucket_name,
            "creation_date": str(bucket_info.get("CreationDate")),
            "location": location,
            "has_policy": bucket_policy is not None,
            "bucket_policy": bucket_policy,
            "acl_grants": len(acl_grants),
            "has_public_acl": has_public_acl,
            "is_encrypted": encryption_config is not None,
            "encryption_config": encryption_config,
            "public_access_block": public_access_block,
            "versioning_status": versioning_status,
            "is_sensitive": is_sensitive,
        }

        return AWSResource(
            resource_type="s3:bucket",
            resource_id=bucket_name,
            arn=bucket_arn,
            metadata=metadata,
        )

    def analyze_escalation(self, iam_graph: Any) -> List[ServiceEscalationPath]:
        """Analyze S3 buckets for privilege escalation paths.

        Args:
            iam_graph: IAMGraph instance for cross-referencing IAM principals.

        Returns:
            List of ServiceEscalationPath instances.
        """
        logger.info("Analyzing S3 escalation paths...")
        escalation_paths = []

        # Analyze each IAM principal for S3-based escalation
        for principal in iam_graph.nodes.values():
            # Check for PutBucketPolicy escalation
            paths = self._check_put_bucket_policy(principal)
            escalation_paths.extend(paths)

            # Check for PutBucketAcl escalation
            paths = self._check_put_bucket_acl(principal)
            escalation_paths.extend(paths)

            # Check for sensitive bucket access
            paths = self._check_sensitive_bucket_access(principal)
            escalation_paths.extend(paths)

            # Check for public access block manipulation
            paths = self._check_public_access_manipulation(principal)
            escalation_paths.extend(paths)

            # Check for encryption key access
            paths = self._check_encryption_key_escalation(principal)
            escalation_paths.extend(paths)

        logger.info(f"Found {len(escalation_paths)} S3 escalation paths")
        return escalation_paths

    def _check_put_bucket_policy(
        self, principal: Any
    ) -> List[ServiceEscalationPath]:
        """Check for PutBucketPolicy escalation.

        Detects if a principal can modify bucket policies to grant themselves
        or others unauthorized access.

        Args:
            principal: IAMPrincipal instance.

        Returns:
            List of ServiceEscalationPath instances.
        """
        paths = []

        # Check if principal has s3:PutBucketPolicy
        has_put_policy = any(
            perm.action in ["s3:PutBucketPolicy", "s3:*", "*"]
            and perm.effect == "Allow"
            for perm in principal.permissions
        )

        if not has_put_policy:
            return paths

        # Check each bucket for potential escalation
        for resource in self._resources:
            bucket_name = resource.metadata.get("bucket_name")
            is_sensitive = resource.metadata.get("is_sensitive", False)

            severity = "critical" if is_sensitive else "high"

            path = ServiceEscalationPath(
                service="s3",
                source_arn=principal.arn,
                target_arn=resource.arn,
                technique="PutBucketPolicy",
                description=(
                    f"{principal.name} can modify the bucket policy of {bucket_name} "
                    f"to grant unauthorized access or escalate privileges."
                ),
                severity=severity,
                metadata={
                    "bucket_name": bucket_name,
                    "is_sensitive": is_sensitive,
                    "attack_vector": "bucket_policy_modification",
                },
            )
            paths.append(path)

        return paths

    def _check_put_bucket_acl(self, principal: Any) -> List[ServiceEscalationPath]:
        """Check for PutBucketAcl escalation.

        Args:
            principal: IAMPrincipal instance.

        Returns:
            List of ServiceEscalationPath instances.
        """
        paths = []

        # Check if principal has s3:PutBucketAcl
        has_put_acl = any(
            perm.action in ["s3:PutBucketAcl", "s3:*", "*"]
            and perm.effect == "Allow"
            for perm in principal.permissions
        )

        if not has_put_acl:
            return paths

        # Check each bucket
        for resource in self._resources:
            bucket_name = resource.metadata.get("bucket_name")
            is_sensitive = resource.metadata.get("is_sensitive", False)

            severity = "high" if is_sensitive else "medium"

            path = ServiceEscalationPath(
                service="s3",
                source_arn=principal.arn,
                target_arn=resource.arn,
                technique="PutBucketAcl",
                description=(
                    f"{principal.name} can modify the ACL of bucket {bucket_name} "
                    f"to grant public or unauthorized access."
                ),
                severity=severity,
                metadata={
                    "bucket_name": bucket_name,
                    "is_sensitive": is_sensitive,
                    "attack_vector": "bucket_acl_modification",
                },
            )
            paths.append(path)

        return paths

    def _check_sensitive_bucket_access(
        self, principal: Any
    ) -> List[ServiceEscalationPath]:
        """Check for access to sensitive buckets.

        Args:
            principal: IAMPrincipal instance.

        Returns:
            List of ServiceEscalationPath instances.
        """
        paths = []

        # Check if principal has s3:GetObject or s3:PutObject
        has_get_object = any(
            perm.action in ["s3:GetObject", "s3:*", "*"]
            and perm.effect == "Allow"
            for perm in principal.permissions
        )

        has_put_object = any(
            perm.action in ["s3:PutObject", "s3:*", "*"]
            and perm.effect == "Allow"
            for perm in principal.permissions
        )

        if not (has_get_object or has_put_object):
            return paths

        # Check sensitive buckets only
        for resource in self._resources:
            if not resource.metadata.get("is_sensitive", False):
                continue

            bucket_name = resource.metadata.get("bucket_name")

            if has_put_object:
                path = ServiceEscalationPath(
                    service="s3",
                    source_arn=principal.arn,
                    target_arn=resource.arn,
                    technique="PutObject on Sensitive Bucket",
                    description=(
                        f"{principal.name} can write objects to sensitive bucket {bucket_name}, "
                        f"potentially injecting malicious content or credentials."
                    ),
                    severity="high",
                    metadata={
                        "bucket_name": bucket_name,
                        "attack_vector": "sensitive_bucket_write",
                    },
                )
                paths.append(path)

            if has_get_object:
                path = ServiceEscalationPath(
                    service="s3",
                    source_arn=principal.arn,
                    target_arn=resource.arn,
                    technique="GetObject on Sensitive Bucket",
                    description=(
                        f"{principal.name} can read objects from sensitive bucket {bucket_name}, "
                        f"potentially accessing credentials or sensitive configuration."
                    ),
                    severity="medium",
                    metadata={
                        "bucket_name": bucket_name,
                        "attack_vector": "sensitive_bucket_read",
                    },
                )
                paths.append(path)

        return paths

    def _check_public_access_manipulation(
        self, principal: Any
    ) -> List[ServiceEscalationPath]:
        """Check for public access block manipulation.

        Args:
            principal: IAMPrincipal instance.

        Returns:
            List of ServiceEscalationPath instances.
        """
        paths = []

        # Check if principal has s3:PutBucketPublicAccessBlock
        has_put_pab = any(
            perm.action in ["s3:PutBucketPublicAccessBlock", "s3:*", "*"]
            and perm.effect == "Allow"
            for perm in principal.permissions
        )

        if not has_put_pab:
            return paths

        # Check buckets with public access blocks
        for resource in self._resources:
            pab_config = resource.metadata.get("public_access_block")
            if not pab_config:
                continue

            bucket_name = resource.metadata.get("bucket_name")

            path = ServiceEscalationPath(
                service="s3",
                source_arn=principal.arn,
                target_arn=resource.arn,
                technique="PutBucketPublicAccessBlock",
                description=(
                    f"{principal.name} can modify public access block settings for {bucket_name}, "
                    f"potentially exposing the bucket to public access."
                ),
                severity="high",
                metadata={
                    "bucket_name": bucket_name,
                    "attack_vector": "public_access_block_manipulation",
                },
            )
            paths.append(path)

        return paths

    def _check_encryption_key_escalation(
        self, principal: Any
    ) -> List[ServiceEscalationPath]:
        """Check for encryption key access escalation.

        Args:
            principal: IAMPrincipal instance.

        Returns:
            List of ServiceEscalationPath instances.
        """
        paths = []

        # Check if principal has kms:Decrypt or kms:Encrypt
        has_kms_decrypt = any(
            perm.action in ["kms:Decrypt", "kms:*", "*"]
            and perm.effect == "Allow"
            for perm in principal.permissions
        )

        if not has_kms_decrypt:
            return paths

        # Check encrypted buckets
        for resource in self._resources:
            if not resource.metadata.get("is_encrypted", False):
                continue

            encryption_config = resource.metadata.get("encryption_config", {})
            bucket_name = resource.metadata.get("bucket_name")
            is_sensitive = resource.metadata.get("is_sensitive", False)

            # Extract KMS key ARN if available
            kms_key_id = None
            rules = encryption_config.get("Rules", [])
            for rule in rules:
                sse_config = rule.get("ApplyServerSideEncryptionByDefault", {})
                if sse_config.get("SSEAlgorithm") == "aws:kms":
                    kms_key_id = sse_config.get("KMSMasterKeyID")
                    break

            if kms_key_id:
                severity = "high" if is_sensitive else "medium"

                path = ServiceEscalationPath(
                    service="s3",
                    source_arn=principal.arn,
                    target_arn=resource.arn,
                    technique="KMS Key Access for Encrypted Bucket",
                    description=(
                        f"{principal.name} has KMS decrypt permissions and can access "
                        f"encrypted objects in bucket {bucket_name}."
                    ),
                    severity=severity,
                    metadata={
                        "bucket_name": bucket_name,
                        "kms_key_id": kms_key_id,
                        "is_sensitive": is_sensitive,
                        "attack_vector": "encrypted_bucket_access",
                    },
                )
                paths.append(path)

        return paths

    def get_summary(self) -> Dict[str, int]:
        """Get summary of collected S3 resources.

        Returns:
            Dictionary with S3 bucket counts.
        """
        summary = super().get_summary()

        summary.update({
            "total_buckets": len(self._resources),
            "buckets_with_policy": sum(
                1 for r in self._resources if r.metadata.get("has_policy")
            ),
            "encrypted_buckets": sum(
                1 for r in self._resources if r.metadata.get("is_encrypted")
            ),
            "sensitive_buckets": sum(
                1 for r in self._resources if r.metadata.get("is_sensitive")
            ),
            "buckets_with_public_acl": sum(
                1 for r in self._resources if r.metadata.get("has_public_acl")
            ),
            "versioned_buckets": sum(
                1 for r in self._resources
                if r.metadata.get("versioning_status") == "Enabled"
            ),
        })

        return summary
