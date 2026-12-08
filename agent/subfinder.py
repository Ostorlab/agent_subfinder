"""Wrapper module around the Subfinder subdomaine discovery tool."""

import io
import logging
import subprocess
import tempfile
from collections.abc import Sequence

logger = logging.getLogger(__name__)


class SubFinder:
    """Class responsible for executing & processing output of the Subfinder discovery tool."""

    def __init__(
        self,
        use_all_sources: bool = False,
        active_only: bool = False,
        excluded_sources: Sequence[str] = (),
        max_time_minutes: int | None = None,
    ) -> None:
        """Initializes the Subfinder wrapper.

        Args:
            use_all_sources: Queries every source, not only the default ones.
            active_only: Keeps only the subdomains that resolve.
            excluded_sources: The sources Subfinder does not query.
            max_time_minutes: Minutes after which Subfinder stops enumerating and returns what it found so far,
                Subfinder's own limit applies when None.
        """
        self._use_all_sources = use_all_sources
        self._active_only = active_only
        self._excluded_sources = excluded_sources
        self._max_time_minutes = max_time_minutes

    _output_file = None

    def __enter__(self):
        self._output_file = tempfile.NamedTemporaryFile(
            suffix=".txt", prefix="subfinder", dir="/tmp"
        )
        return self

    def _subdomain_discovery(self, domain: str, output_file: io.TextIOWrapper) -> None:
        """Runs the subfinder command."""
        logger.info("starting subdomain discovery for %s", domain)
        command = ["subfinder", "-d", domain, "-o", output_file.name, "-duc"]
        if self._use_all_sources is True:
            command.append("-all")
        if self._active_only is True:
            command.append("-active")
        if len(self._excluded_sources) > 0:
            command.extend(["-es", ",".join(self._excluded_sources)])
        if self._max_time_minutes is not None:
            command.extend(["-max-time", str(self._max_time_minutes)])

        subprocess.run(args=command, check=True)

    def _parse_output(self, output_file: io.TextIOWrapper) -> list[str]:
        """Reads the output of the subfinder tool, & returns a list of subdomains."""
        with open(output_file.name, "r", encoding="utf-8") as f:
            sub_domains = f.read().splitlines()
        return sub_domains

    def discover(self, domain: str) -> list[str]:
        """find subdomains for a domain with subfinder tool.

        Args:
            domain to be processed.

        Return:
            list of the subdomains
        """
        self._subdomain_discovery(domain, self._output_file)
        sub_domains = self._parse_output(self._output_file)
        return sub_domains

    def __exit__(self, exc_type, exc_val, exc_tb):
        self._output_file.close()
