"""Main CLI entry point for PathShield."""

import sys
from typing import Optional

import click

from pathshield import __version__
from pathshield.config import load_config, apply_env_overrides, PathShieldConfig
from pathshield.exceptions import PathShieldException
from pathshield.logger import setup_logging, get_logger
from pathshield.aws.session import AWSSession
from pathshield.iam.analyzer import IAMAnalyzer
from pathshield.output.base import OutputEngine

logger = get_logger(__name__)


@click.group()
@click.version_option(version=__version__)
@click.option(
    "--config",
    "-c",
    type=click.Path(exists=True),
    help="Path to configuration file.",
)
@click.option(
    "--profile",
    "-p",
    help="AWS profile to use.",
)
@click.option(
    "--region",
    "-r",
    help="AWS region to scan.",
)
@click.option(
    "--verbose",
    "-v",
    is_flag=True,
    help="Enable verbose output.",
)
@click.pass_context
def main(
    ctx: click.Context,
    config: Optional[str],
    profile: Optional[str],
    region: Optional[str],
    verbose: bool,
):
    """PathShield - AWS Cloud Privilege Escalation Attack Path Scanner."""
    ctx.ensure_object(dict)

    # Load configuration
    pathshield_config = load_config()
    pathshield_config = apply_env_overrides(pathshield_config)

    # Override with CLI options
    if profile:
        pathshield_config.aws.profile = profile
    if region:
        pathshield_config.aws.region = region
    if verbose:
        pathshield_config.logging.verbose = True
        pathshield_config.output.verbose = True

    # Setup logging
    setup_logging(pathshield_config)

    # Store config in context
    ctx.obj["config"] = pathshield_config
    ctx.obj["verbose"] = verbose

    logger.info("PathShield started")
    logger.debug(f"Configuration: {pathshield_config.dict()}")


@main.command()
@click.option(
    "--output-format",
    "-f",
    type=click.Choice(["cli", "json", "sarif", "html"]),
    default="cli",
    help="Output format.",
)
@click.option(
    "--output-file",
    "-o",
    type=click.Path(),
    help="Write output to file.",
)
@click.option(
    "--depth",
    "-d",
    type=int,
    default=3,
    help="Maximum path depth for analysis.",
)
@click.pass_context
def scan(
    ctx: click.Context,
    output_format: str,
    output_file: Optional[str],
    depth: int,
):
    """Scan AWS environment for privilege escalation paths."""
    config: PathShieldConfig = ctx.obj["config"]
    verbose: bool = ctx.obj.get("verbose", False)

    try:
        # Initialize AWS session
        logger.info(f"Initializing AWS session with profile: {config.aws.profile}")
        session = AWSSession(config.aws)

        # Collect and analyze IAM
        logger.info("Collecting IAM data...")
        iam_analyzer = IAMAnalyzer(session)
        graph = iam_analyzer.collect()

        logger.info(f"IAM graph built: {graph.summary()}")

        # Analyze escalation paths
        logger.info("Analyzing privilege escalation paths...")
        escalation_paths = iam_analyzer.analyze_privilege_escalation(max_depth=depth)

        logger.info(f"Found {len(escalation_paths)} potential escalation paths")

        # Format and output results
        output_engine = OutputEngine(output_format=output_format, verbose=verbose)
        result = output_engine.format_scan_result(
            graph=graph,
            escalation_paths=escalation_paths,
            output_file=output_file,
        )

        # Print result for non-file output
        if output_format == "cli":
            print(result)
        elif output_file is None:
            print(result)

        # Exit with error code if critical issues found
        critical_count = sum(1 for p in escalation_paths if p.severity == "critical")
        if critical_count > 0:
            logger.error(f"Found {critical_count} critical privilege escalation paths!")
            sys.exit(2)

        sys.exit(0)

    except PathShieldException as e:
        logger.error(f"PathShield error: {e}")
        sys.exit(1)
    except Exception as e:
        logger.exception(f"Unexpected error: {e}")
        sys.exit(1)


@main.command()
@click.option(
    "--output-format",
    "-f",
    type=click.Choice(["json", "yaml"]),
    default="json",
    help="Configuration output format.",
)
@click.pass_context
def config(ctx: click.Context, output_format: str):
    """Show current configuration."""
    config: PathShieldConfig = ctx.obj["config"]

    if output_format == "json":
        import json
        print(json.dumps(config.dict(), indent=2))
    else:
        import yaml
        print(yaml.dump(config.dict(), default_flow_style=False))


def cli():
    """Entry point for CLI."""
    main()


if __name__ == "__main__":
    cli()

