# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""The SBOM scan: build a software bill of materials with trivy, syft, and cdxgen.

Each tool emits CycloneDX; the components are merged into one deduped SBOM,
annotated with which scanners reported each (see scans/cyclonedx.py `merge`).

cdxgen runs in a no-build, secure mode so it never executes the scanned repo's own
code (see the invocation), and writes its BOM to a file that run_scan reads back --
cdxgen interleaves progress logs on stdout, so stdout is not a reliable channel. It
stays optional: if it fails, trivy + syft still produce the SBOM.
"""

from dataclasses import replace
from uuid import uuid4

from reposcan.execution.context import ExecutionContext
from reposcan.scans.base import DependencyResolvingScan
from reposcan.scans.model import ToolInvocation


def _cdxgen_output() -> str:
    # Each attempt writes a new file; never read a prior attempt's BOM.
    return f"/tmp/reposcan-cdxgen-{uuid4().hex}.json"


def cdxgen_recovery(invocation: ToolInvocation) -> ToolInvocation | None:
    """Build one permissive retry of a failed strict cdxgen command."""
    if invocation.tool != "cdxgen" or "--fail-on-error" not in invocation.args:
        return None
    output = _cdxgen_output()
    args = invocation.args.copy()
    args[args.index("--fail-on-error")] = "--no-fail-on-error"
    args[args.index("-o") + 1] = output
    return replace(invocation, args=args, output_file=output)


class SbomScan(DependencyResolvingScan):
    """Build a software bill of materials for a repository's components."""

    name = "sbom"
    help = "Software bill of materials."

    def invocations(self, ctx: ExecutionContext, target: str) -> list[ToolInvocation]:
        """The trivy, syft, and cdxgen invocations for `target`.

        Args:
            ctx: The started context (unused).
            target: The repository path as seen in the execution context.

        Returns:
            One invocation per tool. trivy and syft emit CycloneDX on stdout; cdxgen
            writes to a file (read back by run_scan) and runs in a no-build, secure
            mode. cdxgen is optional.
        """
        # by default, cdxgen includes development dependencies while trivy and syft
        # exclude them.
        trivy_args = [
            "fs",
            '--scanners=""',  # ensure vuln scanners are NOT enabled for SBOM
            "--skip-version-check",
            "--format",
            "cyclonedx",
        ]
        syft_env = {
            # see https://github.com/anchore/syft/wiki/file-selection
            "SYFT_FILE_METADATA_SELECTION": "none",
            "SYFT_CHECK_FOR_APP_UPDATE": "false",
            # Capture requirements.txt entries that carry a version constraint but no
            # exact pin (e.g. "flask>=2.0"); syft drops them otherwise. Note: no SBOM
            # tool reads pyproject.toml deps in our no-install mode -- see
            # docs/explanation/sbom-generation.md.
            "SYFT_PYTHON_GUESS_UNPINNED_REQUIREMENTS": "true",
        }
        syft_args = [
            f"dir:{target}",
            "-o",
            "cyclonedx-json",
            # Broaden beyond syft's default directory catalogers
            "--override-default-catalogers",
            "all",
        ]
        # --no-install-deps (and the pre-build lifecycle) keep cdxgen to static
        # manifest/lockfile parsing, so it never runs the repo's setup.py/build backend.
        # Use strict exit status to distinguish success before trying recovery.
        cdxgen_args = [
            "--no-install-deps",
            "--lifecycle",
            "pre-build",
            "--no-banner",
            "--fail-on-error",
        ]
        if self.include_dev_dependencies:
            trivy_args.append("--include-dev-deps")
            syft_env["SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES"] = "true"
        else:
            cdxgen_args.append("--required-only")
        trivy_args.append(target)
        cdxgen_output = _cdxgen_output()
        cdxgen_args += ["-o", cdxgen_output, target]

        return [
            ToolInvocation("trivy", trivy_args),
            ToolInvocation(
                tool="syft",
                args=syft_args,
                env=syft_env,
            ),
            ToolInvocation(
                "cdxgen",
                cdxgen_args,
                # CDXGEN_SECURE_MODE is defense-in-depth: if any code path still tried
                # to install, cdxgen would inject python -S and pip --only-binary.
                env={"CDXGEN_SECURE_MODE": "true"},
                output_file=cdxgen_output,
                optional=True,
            ),
        ]
