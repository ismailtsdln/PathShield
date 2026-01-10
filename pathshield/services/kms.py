"""KMS service plugin for PathShield."""

from typing import Any, Dict, List, Optional

from pathshield.aws.session import AWSResource, AWSSession
from pathshield.logger import get_logger
from pathshield.services.base import BaseServicePlugin, ServiceEscalationPath

logger = get_logger(__name__)


class KMSServicePlugin(BaseServicePlugin):
    """AWS KMS privilege escalation detection plugin.

    Detects escalation paths through:
    - kms:Decrypt - Decrypt encrypted data containing credentials
    - kms:CreateGrant - Grant key access to other principals
    - kms:PutKeyPolicy - Modify key policies for unauthorized access
    - kms:ScheduleKeyDeletion - Delete encryption keys
    - Access to keys encrypting sensitive data
    """

    name = "kms"
    version = "1.0.0"
    description = "AWS KMS privilege escalation detection"
    dependencies = [
        "kms:ListKeys",
        "kms:DescribeKey",
        "kms:GetKeyPolicy",
        "kms:ListAliases",
    ]

    DANGEROUS_PERMISSIONS = [
        "kms:Decrypt",
        "kms:Encrypt",
        "kms:CreateGrant",
        "kms:PutKeyPolicy",
        "kms:ScheduleKeyDeletion",
        "kms:DisableKey",
        "kms:EnableKey",
    ]

    SENSITIVE_KEY_PATTERNS = [
        "secret",
        "credential",
        "password",
        "token",
        "rds",
        "database",
        "backup",
        "master",
        "admin",
    ]

    def __init__(self, session: AWSSession):
        """Initialize KMS service plugin.

        Args:
            session: AWSSession instance.
        """
        super().__init__(session)
        self.kms_client = session.get_client("kms")

    def collect(self) -> List[AWSResource]:
        """Collect KMS keys from AWS.

        Returns:
            List of AWSResource instances representing KMS keys.
        """
        logger.info("Collecting KMS keys...")
        keys = []

        try:
            # List all KMS keys
            paginator = self.kms_client.get_paginator("list_keys")
            key_ids = []

            for page in paginator.paginate():
                key_ids.extend(page.get("Keys", []))

            # Get details for each key
            for key_info in key_ids:
                key_id = key_info.get("KeyId")
                resource = self._parse_key(key_id)
                if resource:
                    keys.append(resource)

            logger.info(f"Collected {len(keys)} KMS keys")

        except Exception as e:
            logger.warning(f"Failed to collect KMS keys: {e}")

        self._resources = keys
        return keys

    def _parse_key(self, key_id: str) -> Optional[AWSResource]:
        """Parse KMS key data into AWSResource.

        Args:
            key_id: KMS key ID.

        Returns:
            AWSResource instance or None if key cannot be accessed.
        """
        try:
            # Get key metadata
            key_metadata = self.kms_client.describe_key(KeyId=key_id)
            key_data = key_metadata.get("KeyMetadata", {})

            key_arn = key_data.get("Arn")
            key_state = key_data.get("KeyState")

            # Skip keys that are pending deletion or disabled
            if key_state in ["PendingDeletion", "PendingImport"]:
                return None

            # Get key policy
            key_policy = None
            try:
                policy_response = self.kms_client.get_key_policy(
                    KeyId=key_id, PolicyName="default"
                )
                key_policy = policy_response.get("Policy")
            except Exception as e:
                logger.debug(f"Failed to get policy for key {key_id}: {e}")

            # Get key aliases
            aliases = []
            try:
                aliases_response = self.kms_client.list_aliases(KeyId=key_id)
                aliases = [
                    alias.get("AliasName")
                    for alias in aliases_response.get("Aliases", [])
                ]
            except Exception as e:
                logger.debug(f"Failed to get aliases for key {key_id}: {e}")

            # Get key grants
            grants = []
            try:
                grants_response = self.kms_client.list_grants(KeyId=key_id)
                grants = grants_response.get("Grants", [])
            except Exception as e:
                logger.debug(f"Failed to get grants for key {key_id}: {e}")

            # Check if key is used for sensitive services
            is_sensitive = self._is_sensitive_key(aliases, key_data)

            # Check if key allows external access
            has_external_access = self._check_external_access(key_policy)

            metadata = {
                "key_id": key_id,
                "key_state": key_state,
                "creation_date": str(key_data.get("CreationDate")),
                "description": key_data.get("Description", ""),
                "key_usage": key_data.get("KeyUsage"),
                "key_manager": key_data.get("KeyManager"),  # AWS or CUSTOMER
                "enabled": key_data.get("Enabled", False),
                "aliases": aliases,
                "has_policy": key_policy is not None,
                "key_policy": key_policy,
                "grant_count": len(grants),
                "grants": grants,
                "is_sensitive": is_sensitive,
                "has_external_access": has_external_access,
                "multi_region": key_data.get("MultiRegion", False),
            }

            return AWSResource(
                resource_type="kms:key",
                resource_id=key_id,
                arn=key_arn,
                metadata=metadata,
            )

        except Exception as e:
            logger.debug(f"Failed to parse KMS key {key_id}: {e}")
            return None

    def _is_sensitive_key(self, aliases: List[str], key_data: Dict[str, Any]) -> bool:
        """Check if a KMS key is used for sensitive data.

        Args:
            aliases: List of key aliases.
            key_data: Key metadata.

        Returns:
            True if key is sensitive.
        """
        # Check aliases for sensitive patterns
        for alias in aliases:
            alias_lower = alias.lower()
            if any(pattern in alias_lower for pattern in self.SENSITIVE_KEY_PATTERNS):
                return True

        # Check description for sensitive patterns
        description = key_data.get("Description", "").lower()
        if any(pattern in description for pattern in self.SENSITIVE_KEY_PATTERNS):
            return True

        return False

    def _check_external_access(self, key_policy: Optional[str]) -> bool:
        """Check if key policy allows external access.

        Args:
            key_policy: Key policy JSON string.

        Returns:
            True if policy allows external access.
        """
        if not key_policy:
            return False

        try:
            import json

            policy = json.loads(key_policy)
            statements = policy.get("Statement", [])

            if isinstance(statements, dict):
                statements = [statements]

            for statement in statements:
                effect = statement.get("Effect")
                if effect != "Allow":
                    continue

                principal = statement.get("Principal", {})

                # Check for wildcard principals
                if principal == "*":
                    return True

                # Check for AWS principal with wildcards
                aws_principals = principal.get("AWS", [])
                if isinstance(aws_principals, str):
                    aws_principals = [aws_principals]

                for arn in aws_principals:
                    if "*" in arn or arn == "*":
                        return True

        except Exception as e:
            logger.debug(f"Failed to parse key policy: {e}")

        return False

    def analyze_escalation(self, iam_graph: Any) -> List[ServiceEscalationPath]:
        """Analyze KMS keys for privilege escalation paths.

        Args:
            iam_graph: IAMGraph instance for cross-referencing IAM principals.

        Returns:
            List of ServiceEscalationPath instances.
        """
        logger.info("Analyzing KMS escalation paths...")
        escalation_paths = []

        # Analyze each IAM principal for KMS-based escalation
        for principal in iam_graph.nodes.values():
            # Check for Decrypt permission on sensitive keys
            paths = self._check_decrypt_sensitive_keys(principal)
            escalation_paths.extend(paths)

            # Check for CreateGrant escalation
            paths = self._check_create_grant(principal)
            escalation_paths.extend(paths)

            # Check for PutKeyPolicy escalation
            paths = self._check_put_key_policy(principal)
            escalation_paths.extend(paths)

            # Check for key deletion/disabling
            paths = self._check_key_destruction(principal)
            escalation_paths.extend(paths)

            # Check for grant-based escalation
            paths = self._check_grant_escalation(principal)
            escalation_paths.extend(paths)

        logger.info(f"Found {len(escalation_paths)} KMS escalation paths")
        return escalation_paths

    def _check_decrypt_sensitive_keys(
        self, principal: Any
    ) -> List[ServiceEscalationPath]:
        """Check for Decrypt permission on sensitive keys.

        Args:
            principal: IAMPrincipal instance.

        Returns:
            List of ServiceEscalationPath instances.
        """
        paths = []

        # Check if principal has kms:Decrypt
        has_decrypt = any(
            perm.action in ["kms:Decrypt", "kms:*", "*"] and perm.effect == "Allow"
            for perm in principal.permissions
        )

        if not has_decrypt:
            return paths

        # Check sensitive keys
        for resource in self._resources:
            if not resource.metadata.get("is_sensitive", False):
                continue

            if not resource.metadata.get("enabled", False):
                continue

            key_id = resource.metadata.get("key_id")
            aliases = resource.metadata.get("aliases", [])
            description = resource.metadata.get("description", "")

            path = ServiceEscalationPath(
                service="kms",
                source_arn=principal.arn,
                target_arn=resource.arn,
                technique="Decrypt Sensitive Key",
                description=(
                    f"{principal.name} can decrypt data encrypted with sensitive KMS key "
                    f"{key_id} (aliases: {', '.join(aliases) if aliases else 'none'}). "
                    f"This may expose credentials or sensitive configuration."
                ),
                severity="high",
                metadata={
                    "key_id": key_id,
                    "aliases": aliases,
                    "description": description,
                    "attack_vector": "decrypt_sensitive_data",
                },
            )
            paths.append(path)

        return paths

    def _check_create_grant(self, principal: Any) -> List[ServiceEscalationPath]:
        """Check for CreateGrant escalation.

        Args:
            principal: IAMPrincipal instance.

        Returns:
            List of ServiceEscalationPath instances.
        """
        paths = []

        # Check if principal has kms:CreateGrant
        has_create_grant = any(
            perm.action in ["kms:CreateGrant", "kms:*", "*"] and perm.effect == "Allow"
            for perm in principal.permissions
        )

        if not has_create_grant:
            return paths

        # Check each KMS key
        for resource in self._resources:
            key_id = resource.metadata.get("key_id")
            is_sensitive = resource.metadata.get("is_sensitive", False)

            severity = "critical" if is_sensitive else "high"

            path = ServiceEscalationPath(
                service="kms",
                source_arn=principal.arn,
                target_arn=resource.arn,
                technique="CreateGrant",
                description=(
                    f"{principal.name} can create grants for KMS key {key_id}, "
                    f"allowing them to delegate key usage permissions to other principals "
                    f"and potentially escalate privileges."
                ),
                severity=severity,
                metadata={
                    "key_id": key_id,
                    "is_sensitive": is_sensitive,
                    "attack_vector": "grant_delegation",
                },
            )
            paths.append(path)

        return paths

    def _check_put_key_policy(self, principal: Any) -> List[ServiceEscalationPath]:
        """Check for PutKeyPolicy escalation.

        Args:
            principal: IAMPrincipal instance.

        Returns:
            List of ServiceEscalationPath instances.
        """
        paths = []

        # Check if principal has kms:PutKeyPolicy
        has_put_policy = any(
            perm.action in ["kms:PutKeyPolicy", "kms:*", "*"] and perm.effect == "Allow"
            for perm in principal.permissions
        )

        if not has_put_policy:
            return paths

        # This is critical for all keys
        for resource in self._resources:
            key_id = resource.metadata.get("key_id")
            is_sensitive = resource.metadata.get("is_sensitive", False)

            path = ServiceEscalationPath(
                service="kms",
                source_arn=principal.arn,
                target_arn=resource.arn,
                technique="PutKeyPolicy",
                description=(
                    f"{principal.name} can modify the key policy for KMS key {key_id}, "
                    f"allowing them to grant themselves or others full access to the key."
                ),
                severity="critical",
                metadata={
                    "key_id": key_id,
                    "is_sensitive": is_sensitive,
                    "attack_vector": "policy_modification",
                },
            )
            paths.append(path)

        return paths

    def _check_key_destruction(self, principal: Any) -> List[ServiceEscalationPath]:
        """Check for key deletion or disabling permissions.

        Args:
            principal: IAMPrincipal instance.

        Returns:
            List of ServiceEscalationPath instances.
        """
        paths = []

        # Check for deletion/disabling permissions
        has_delete = any(
            perm.action in ["kms:ScheduleKeyDeletion", "kms:*", "*"]
            and perm.effect == "Allow"
            for perm in principal.permissions
        )

        has_disable = any(
            perm.action in ["kms:DisableKey", "kms:*", "*"] and perm.effect == "Allow"
            for perm in principal.permissions
        )

        if not (has_delete or has_disable):
            return paths

        # Check sensitive or production keys
        for resource in self._resources:
            if not resource.metadata.get("is_sensitive", False):
                continue

            key_id = resource.metadata.get("key_id")
            technique = "ScheduleKeyDeletion" if has_delete else "DisableKey"

            path = ServiceEscalationPath(
                service="kms",
                source_arn=principal.arn,
                target_arn=resource.arn,
                technique=technique,
                description=(
                    f"{principal.name} can {'delete' if has_delete else 'disable'} "
                    f"sensitive KMS key {key_id}, potentially causing data loss or "
                    f"denial of service."
                ),
                severity="high",
                metadata={
                    "key_id": key_id,
                    "attack_vector": "key_destruction",
                    "can_delete": has_delete,
                    "can_disable": has_disable,
                },
            )
            paths.append(path)

        return paths

    def _check_grant_escalation(self, principal: Any) -> List[ServiceEscalationPath]:
        """Check for escalation through existing grants.

        Args:
            principal: IAMPrincipal instance.

        Returns:
            List of ServiceEscalationPath instances.
        """
        paths = []

        # Check if principal is a grantee on any keys
        for resource in self._resources:
            grants = resource.metadata.get("grants", [])
            key_id = resource.metadata.get("key_id")

            for grant in grants:
                grantee_principal = grant.get("GranteePrincipal", "")

                # Check if this principal is a grantee
                if principal.arn not in grantee_principal:
                    continue

                operations = grant.get("Operations", [])
                is_sensitive = resource.metadata.get("is_sensitive", False)

                # Check for dangerous operations in grant
                dangerous_ops = [
                    op
                    for op in operations
                    if op in ["Decrypt", "CreateGrant", "DescribeKey"]
                ]

                if dangerous_ops:
                    path = ServiceEscalationPath(
                        service="kms",
                        source_arn=principal.arn,
                        target_arn=resource.arn,
                        technique="Grant-Based Access",
                        description=(
                            f"{principal.name} has a KMS grant on key {key_id} "
                            f"with operations: {', '.join(dangerous_ops)}."
                        ),
                        severity="medium" if not is_sensitive else "high",
                        metadata={
                            "key_id": key_id,
                            "grant_id": grant.get("GrantId"),
                            "operations": operations,
                            "is_sensitive": is_sensitive,
                            "attack_vector": "grant_based_access",
                        },
                    )
                    paths.append(path)

        return paths

    def get_summary(self) -> Dict[str, int]:
        """Get summary of collected KMS resources.

        Returns:
            Dictionary with KMS key counts.
        """
        summary = super().get_summary()

        customer_managed = sum(
            1
            for r in self._resources
            if r.metadata.get("key_manager") == "CUSTOMER"
        )

        aws_managed = sum(
            1 for r in self._resources if r.metadata.get("key_manager") == "AWS"
        )

        summary.update(
            {
                "total_keys": len(self._resources),
                "customer_managed_keys": customer_managed,
                "aws_managed_keys": aws_managed,
                "enabled_keys": sum(
                    1 for r in self._resources if r.metadata.get("enabled")
                ),
                "sensitive_keys": sum(
                    1 for r in self._resources if r.metadata.get("is_sensitive")
                ),
                "keys_with_grants": sum(
                    1 for r in self._resources if r.metadata.get("grant_count", 0) > 0
                ),
                "keys_with_external_access": sum(
                    1
                    for r in self._resources
                    if r.metadata.get("has_external_access")
                ),
            }
        )

        return summary
