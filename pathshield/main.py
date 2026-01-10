"""Main CLI entry point for PathShield."""

import sys
from pathlib import Path
from typing import Optional

import click
from rich import print

from pathshield import __version__
from pathshield.config import AWSConfig, load_config, PathShieldConfig
from pathshield.iam.analyzer import IAMAnalyzer
from pathshield.logger import setup_logging
from pathshield.output.base import OutputEngine


@click.group()
@click.version_option(version=__version__)
@click.option(
    "--config",
    type=click.Path(exists=True, path_type=Path),
    help="Path to configuration file",
)
@click.option(
    "--profile",
    default=None,
    help="AWS profile name",
)
@click.option(
    "--region",
    default=None,
    help="AWS region",
)
@click.option(
    "--verbose",
    is_flag=True,
    default=False,
    help="Enable verbose output",
)
@click.pass_context
def main(
    ctx: click.Context,
    config: Optional[Path],
    profile: Optional[str],
    region: Optional[str],
    verbose: bool,
):
    """PathShield - AWS Cloud Privilege Escalation Attack Path Scanner."""
    ctx.ensure_object(dict)

    # Load configuration
    cfg = load_config(config)

    # Apply CLI overrides
    if profile:
        cfg.aws.profile = profile
    if region:
        cfg.aws.region = region
    if verbose:
        cfg.logging.verbose = True
        cfg.logging.level = "DEBUG"

    # Set up logging
    setup_logging(cfg)

    # Store config in context
    ctx.obj["config"] = cfg
    ctx.obj["verbose"] = verbose


@main.command()
@click.option(
    "--output",
    type=click.Choice(["cli", "json", "sarif", "html"]),
    default="cli",
    help="Output format",
)
@click.option(
    "--output-file",
    type=click.Path(path_type=Path),
    default=None,
    help="Output file path",
)
@click.option(
    "--max-depth",
    default=5,
    help="Maximum path depth for escalation analysis",
)
@click.pass_context
def scan(
    ctx: click.Context,
    output: str,
    output_file: Optional[Path],
    max_depth: int,
):
    """Scan AWS environment for privilege escalation paths."""
    from pathshield.logger import get_logger
    logger = get_logger(__name__)

    cfg: PathShieldConfig = ctx.obj["config"]

    print("[bold]PathShield - AWS Privilege Escalation Scanner[/bold]")
    print(f"Region: {cfg.aws.region}")
    print(f"Profile: {cfg.aws.profile}")
    print()

    try:
        from pathshield.aws.session import AWSSession

        # Initialize AWS session
        session = AWSSession(cfg.aws)

        # Collect and analyze IAM
        logger.info("Collecting IAM data...")
        iam_analyzer = IAMAnalyzer(session)
        graph = iam_analyzer.collect()

        # Analyze escalation paths
        logger.info("Analyzing privilege escalation paths...")
        escalation_paths = iam_analyzer.analyze_privilege_escalation(max_depth=max_depth)

        # Output results
        output_engine = OutputEngine(output_format=output, verbose=ctx.obj["verbose"])
        result = output_engine.format_scan_result(
            graph=graph,
            escalation_paths=escalation_paths,
            output_file=str(output_file) if output_file else None,
        )

        if output == "cli":
            print(result)
        else:
            print(f"\n[green]Results written to: {output_file}[/green]" if output_file else "")

    except Exception as e:
        logger.error(f"Scan failed: {e}")
        click.echo(f"Error: {e}", err=True)
        sys.exit(1)


@main.command()
@click.option(
    "--output",
    type=click.Choice(["json", "yaml"]),
    default="yaml",
    help="Output format",
)
@click.pass_context
def config(ctx: click.Context, output: str):
    """Show current configuration."""
    from rich.pretty import pprint
    from pathshield.logger import get_logger
    logger = get_logger(__name__)

    cfg: PathShieldConfig = ctx.obj["config"]

    if output == "yaml":
        import yaml
        yaml_output = yaml.dump(cfg.dict(), default_flow_style=False)
        print(yaml_output)
    else:
        pprint(cfg.dict())


@main.command()
@click.pass_context
def version(ctx: click.Context):
    """Show version information."""
    from pathshield import __version__
    from platform import python_version
    import boto3

    click.echo(f"PathShield version: {__version__}")
    click.echo(f"Python version: {python_version()}")
    click.echo(f"Boto3 version: {boto3.__version__}")


if __name__ == "__main__":
    main(obj={})

