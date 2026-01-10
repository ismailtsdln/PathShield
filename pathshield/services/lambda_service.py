"""Lambda service plugin for PathShield."""

from typing import Any, Dict, List

from pathshield.aws.session import AWSResource, AWSSession
from pathshield.logger import get_logger
from pathshield.services.base import BaseServicePlugin, ServiceEscalationPath

logger = get_logger(__name__)


class LambdaServicePlugin(BaseServicePlugin):
    """AWS Lambda privilege escalation detection plugin.

    Detects escalation paths through:
    - PassRole + CreateFunction/UpdateFunctionCode
    - Lambda function invocation with privileged roles
    - Environment variable manipulation
    - Lambda layer injection
    """

    name = "lambda"
    version = "1.0.0"
    description = "AWS Lambda privilege escalation detection"
    dependencies = [
        "lambda:ListFunctions",
        "lambda:GetFunction",
        "lambda:GetFunctionConfiguration",
        "iam:GetRole",
    ]

    DANGEROUS_PERMISSIONS = [
        "lambda:CreateFunction",
        "lambda:UpdateFunctionCode",
        "lambda:UpdateFunctionConfiguration",
        "lambda:InvokeFunction",
        "iam:PassRole",
    ]

    def __init__(self, session: AWSSession):
        """Initialize Lambda service plugin.

        Args:
            session: AWSSession instance.
        """
        super().__init__(session)
        self.lambda_client = session.get_client("lambda")
        self.iam_client = session.get_client("iam")

    def collect(self) -> List[AWSResource]:
        """Collect Lambda functions from AWS.

        Returns:
            List of AWSResource instances representing Lambda functions.
        """
        logger.info("Collecting Lambda functions...")
        functions = []

        try:
            paginator = self.lambda_client.get_paginator("list_functions")
            for page in paginator.paginate():
                for function in page.get("Functions", []):
                    resource = self._parse_function(function)
                    if resource:
                        functions.append(resource)

            logger.info(f"Collected {len(functions)} Lambda functions")

        except Exception as e:
            logger.warning(f"Failed to collect Lambda functions: {e}")

        self._resources = functions
        return functions

    def _parse_function(self, function: Dict[str, Any]) -> AWSResource:
        """Parse Lambda function data into AWSResource.

        Args:
            function: Lambda function data from AWS API.

        Returns:
            AWSResource instance.
        """
        function_name = function.get("FunctionName")
        function_arn = function.get("FunctionArn")
        role_arn = function.get("Role")

        # Get additional function details
        try:
            config = self.lambda_client.get_function_configuration(
                FunctionName=function_name
            )

            environment_vars = config.get("Environment", {}).get("Variables", {})
            layers = config.get("Layers", [])

        except Exception as e:
            logger.debug(f"Failed to get config for {function_name}: {e}")
            environment_vars = {}
            layers = []

        metadata = {
            "function_name": function_name,
            "runtime": function.get("Runtime"),
            "role_arn": role_arn,
            "handler": function.get("Handler"),
            "code_size": function.get("CodeSize"),
            "memory_size": function.get("MemorySize"),
            "timeout": function.get("Timeout"),
            "last_modified": function.get("LastModified"),
            "environment_variables": environment_vars,
            "layers": [layer.get("Arn") for layer in layers],
            "has_vpc_config": bool(function.get("VpcConfig", {}).get("VpcId")),
        }

        return AWSResource(
            resource_type="lambda:function",
            resource_id=function_name,
            arn=function_arn,
            metadata=metadata,
        )

    def analyze_escalation(self, iam_graph: Any) -> List[ServiceEscalationPath]:
        """Analyze Lambda functions for privilege escalation paths.

        Args:
            iam_graph: IAMGraph instance for cross-referencing IAM principals.

        Returns:
            List of ServiceEscalationPath instances.
        """
        logger.info("Analyzing Lambda escalation paths...")
        escalation_paths = []

        # Analyze each IAM principal for Lambda-based escalation
        for principal in iam_graph.nodes.values():
            # Check for PassRole + CreateFunction escalation
            paths = self._check_passrole_createfunction(principal, iam_graph)
            escalation_paths.extend(paths)

            # Check for UpdateFunctionCode escalation
            paths = self._check_update_function_code(principal, iam_graph)
            escalation_paths.extend(paths)

            # Check for InvokeFunction with privileged functions
            paths = self._check_invoke_privileged_function(principal)
            escalation_paths.extend(paths)

            # Check for environment variable manipulation
            paths = self._check_environment_variable_escalation(principal)
            escalation_paths.extend(paths)

        logger.info(f"Found {len(escalation_paths)} Lambda escalation paths")
        return escalation_paths

    def _check_passrole_createfunction(
        self, principal: Any, iam_graph: Any
    ) -> List[ServiceEscalationPath]:
        """Check for PassRole + CreateFunction escalation.

        Detects if a principal can create a Lambda function with a privileged role
        and then invoke it to assume that role's permissions.

        Args:
            principal: IAMPrincipal instance.
            iam_graph: IAMGraph instance.

        Returns:
            List of ServiceEscalationPath instances.
        """
        paths = []

        # Check if principal has lambda:CreateFunction and iam:PassRole
        has_create_function = any(
            perm.action in ["lambda:CreateFunction", "lambda:*", "*"]
            and perm.effect == "Allow"
            for perm in principal.permissions
        )

        has_pass_role = any(
            perm.action in ["iam:PassRole", "iam:*", "*"]
            and perm.effect == "Allow"
            for perm in principal.permissions
        )

        has_invoke = any(
            perm.action in ["lambda:InvokeFunction", "lambda:*", "*"]
            and perm.effect == "Allow"
            for perm in principal.permissions
        )

        if has_create_function and has_pass_role:
            # Find privileged roles that could be passed
            privileged_roles = self._find_privileged_roles(iam_graph)

            for role in privileged_roles:
                severity = "critical" if has_invoke else "high"

                path = ServiceEscalationPath(
                    service="lambda",
                    source_arn=principal.arn,
                    target_arn=role.arn,
                    technique="PassRole + CreateFunction",
                    description=(
                        f"{principal.name} can create a Lambda function with privileged role "
                        f"{role.name} and then invoke it to execute code with elevated privileges."
                    ),
                    severity=severity,
                    metadata={
                        "principal_type": principal.principal_type.value,
                        "can_invoke": has_invoke,
                        "attack_vector": "create_function_with_privileged_role",
                    },
                )
                paths.append(path)

        return paths

    def _check_update_function_code(
        self, principal: Any, iam_graph: Any
    ) -> List[ServiceEscalationPath]:
        """Check for UpdateFunctionCode escalation.

        Detects if a principal can update the code of existing Lambda functions
        that have privileged execution roles.

        Args:
            principal: IAMPrincipal instance.
            iam_graph: IAMGraph instance.

        Returns:
            List of ServiceEscalationPath instances.
        """
        paths = []

        # Check if principal has lambda:UpdateFunctionCode
        has_update_code = any(
            perm.action in ["lambda:UpdateFunctionCode", "lambda:*", "*"]
            and perm.effect == "Allow"
            for perm in principal.permissions
        )

        if not has_update_code:
            return paths

        # Find Lambda functions with privileged roles
        for resource in self._resources:
            role_arn = resource.metadata.get("role_arn")
            if not role_arn:
                continue

            role = iam_graph.get_node(role_arn)
            if not role:
                continue

            # Check if role is privileged
            if self._is_privileged_role(role):
                path = ServiceEscalationPath(
                    service="lambda",
                    source_arn=principal.arn,
                    target_arn=role_arn,
                    technique="UpdateFunctionCode",
                    description=(
                        f"{principal.name} can update the code of Lambda function "
                        f"{resource.resource_id} which executes with privileged role {role.name}."
                    ),
                    severity="high",
                    metadata={
                        "function_name": resource.resource_id,
                        "function_arn": resource.arn,
                        "attack_vector": "update_existing_function_code",
                    },
                )
                paths.append(path)

        return paths

    def _check_invoke_privileged_function(
        self, principal: Any
    ) -> List[ServiceEscalationPath]:
        """Check for InvokeFunction on privileged Lambda functions.

        Args:
            principal: IAMPrincipal instance.

        Returns:
            List of ServiceEscalationPath instances.
        """
        paths = []

        # Check if principal has lambda:InvokeFunction
        has_invoke = any(
            perm.action in ["lambda:InvokeFunction", "lambda:*", "*"]
            and perm.effect == "Allow"
            for perm in principal.permissions
        )

        if not has_invoke:
            return paths

        # Check each Lambda function for dangerous configurations
        for resource in self._resources:
            function_name = resource.metadata.get("function_name")
            role_arn = resource.metadata.get("role_arn")
            env_vars = resource.metadata.get("environment_variables", {})

            # Check if function has sensitive environment variables
            has_sensitive_env = any(
                key.upper() in ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "API_KEY", "PASSWORD", "SECRET"]
                for key in env_vars.keys()
            )

            if has_sensitive_env or self._has_admin_permissions(role_arn):
                path = ServiceEscalationPath(
                    service="lambda",
                    source_arn=principal.arn,
                    target_arn=resource.arn,
                    technique="InvokeFunction",
                    description=(
                        f"{principal.name} can invoke Lambda function {function_name} "
                        f"which has sensitive environment variables or admin permissions."
                    ),
                    severity="medium",
                    metadata={
                        "function_name": function_name,
                        "has_sensitive_env": has_sensitive_env,
                        "role_arn": role_arn,
                    },
                )
                paths.append(path)

        return paths

    def _check_environment_variable_escalation(
        self, principal: Any
    ) -> List[ServiceEscalationPath]:
        """Check for environment variable manipulation escalation.

        Args:
            principal: IAMPrincipal instance.

        Returns:
            List of ServiceEscalationPath instances.
        """
        paths = []

        # Check if principal has lambda:UpdateFunctionConfiguration
        has_update_config = any(
            perm.action in ["lambda:UpdateFunctionConfiguration", "lambda:*", "*"]
            and perm.effect == "Allow"
            for perm in principal.permissions
        )

        if not has_update_config:
            return paths

        # Find functions that could be exploited
        for resource in self._resources:
            function_name = resource.metadata.get("function_name")

            path = ServiceEscalationPath(
                service="lambda",
                source_arn=principal.arn,
                target_arn=resource.arn,
                technique="UpdateFunctionConfiguration",
                description=(
                    f"{principal.name} can modify environment variables of Lambda function "
                    f"{function_name} to inject malicious configuration or credentials."
                ),
                severity="medium",
                metadata={
                    "function_name": function_name,
                    "attack_vector": "environment_variable_injection",
                },
            )
            paths.append(path)

        return paths

    def _find_privileged_roles(self, iam_graph: Any) -> List[Any]:
        """Find privileged IAM roles.

        Args:
            iam_graph: IAMGraph instance.

        Returns:
            List of privileged IAMPrincipal instances.
        """
        privileged_keywords = ["admin", "superuser", "root", "full-access", "poweruser"]
        privileged_roles = []

        for principal in iam_graph.nodes.values():
            if principal.principal_type.value != "role":
                continue

            # Check role name for privileged keywords
            if any(keyword in principal.name.lower() for keyword in privileged_keywords):
                privileged_roles.append(principal)
                continue

            # Check permissions for admin-level access
            has_admin_perms = any(
                perm.action == "*" and perm.resource == "*" and perm.effect == "Allow"
                for perm in principal.permissions
            )

            if has_admin_perms:
                privileged_roles.append(principal)

        return privileged_roles

    def _is_privileged_role(self, role: Any) -> bool:
        """Check if a role is privileged.

        Args:
            role: IAMPrincipal instance.

        Returns:
            True if role is privileged.
        """
        privileged_keywords = ["admin", "superuser", "root", "full-access", "poweruser"]

        # Check role name
        if any(keyword in role.name.lower() for keyword in privileged_keywords):
            return True

        # Check permissions
        has_admin_perms = any(
            perm.action == "*" and perm.resource == "*" and perm.effect == "Allow"
            for perm in role.permissions
        )

        return has_admin_perms

    def _has_admin_permissions(self, role_arn: str) -> bool:
        """Check if a role ARN has admin permissions.

        Args:
            role_arn: Role ARN to check.

        Returns:
            True if role has admin permissions.
        """
        if not role_arn:
            return False

        try:
            role_name = role_arn.split("/")[-1]

            # Check role name for admin keywords
            admin_keywords = ["admin", "superuser", "root", "full-access"]
            return any(keyword in role_name.lower() for keyword in admin_keywords)

        except Exception:
            return False

    def get_summary(self) -> Dict[str, int]:
        """Get summary of collected Lambda resources.

        Returns:
            Dictionary with Lambda function counts.
        """
        summary = super().get_summary()

        # Count functions by runtime
        runtimes = {}
        for resource in self._resources:
            runtime = resource.metadata.get("runtime", "unknown")
            runtimes[runtime] = runtimes.get(runtime, 0) + 1

        summary.update({
            "total_functions": len(self._resources),
            "functions_with_layers": sum(
                1 for r in self._resources if r.metadata.get("layers")
            ),
            "functions_with_vpc": sum(
                1 for r in self._resources if r.metadata.get("has_vpc_config")
            ),
            "runtimes": runtimes,
        })

        return summary
