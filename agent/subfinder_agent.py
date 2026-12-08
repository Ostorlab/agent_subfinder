"""Agent implementation for Subfinder : subdomain discovery tool that discovers valid subdomains for websites."""

import logging

import tld
from ostorlab.agent import agent
from ostorlab.agent import definitions as agent_definitions
from ostorlab.agent.message import message as m
from ostorlab.agent.mixins import agent_persist_mixin
from ostorlab.runtimes import definitions as runtime_definitions
from rich import logging as rich_logging

from agent import config as agent_config
from agent import provider_config_manager, subfinder, thc

logging.basicConfig(
    format="%(message)s",
    datefmt="[%X]",
    handlers=[rich_logging.RichHandler(rich_tracebacks=True)],
    level="INFO",
    force=True,
)

logger = logging.getLogger(__name__)

provider_config_mgr = provider_config_manager.ProviderConfigManager()


def _subdomains_of(domain: str, names: list[str]) -> list[str]:
    """The names under `domain`, lower-cased, each once and sorted."""
    lowered = {name.strip().lower() for name in names}
    return sorted(name for name in lowered if name.endswith(f".{domain}"))


class SubfinderAgent(agent.Agent, agent_persist_mixin.AgentPersistMixin):
    """Subfinder agent implementation."""

    def __init__(
        self,
        agent_definition: agent_definitions.AgentDefinition,
        agent_settings: runtime_definitions.AgentSettings,
    ) -> None:
        agent.Agent.__init__(self, agent_definition, agent_settings)

        self.update_providers_api_keys(self.args)

        self._use_all_sources: bool = self.args.get("use_all_sources") or False
        self._active_only: bool = self.args.get("active_only") or False
        self._excluded_sources: list[str] = self.args.get("excluded_sources") or []
        self._max_time_minutes: int | None = self._read_max_time_minutes()
        self._emit_subdomains_as_assets: bool = (
            self.args.get("emit_subdomains_as_assets") is not False
        )
        agent_persist_mixin.AgentPersistMixin.__init__(self, agent_settings)

    def _read_max_time_minutes(self) -> int | None:
        """The minutes Subfinder may enumerate for, None when the argument is unset or below the 1 minute
        Subfinder needs."""
        value = self.args.get("max_time_minutes")
        if value is None:
            return None
        minutes = int(value)
        if minutes < 1:
            logger.warning(
                "Ignoring max_time_minutes=%s, Subfinder needs at least 1 minute.",
                value,
            )
            return None
        return minutes

    def _new_subfinder(self) -> subfinder.SubFinder:
        """Subfinder wrapper set with the arguments of the agent."""
        return subfinder.SubFinder(
            use_all_sources=self._use_all_sources,
            active_only=self._active_only,
            excluded_sources=self._excluded_sources,
            max_time_minutes=self._max_time_minutes,
        )

    def update_providers_api_keys(self, args: dict[str, str | None]) -> None:
        """Updates providers configuration with API keys from arguments."""

        logger.info("Starting update of providers configuration with API keys.")

        for arg, value in args.items():
            if value is None or arg not in agent_config.PROVIDER_ARG_MAP:
                continue

            provider_api_key = value

            if provider_api_key.strip() == "":
                logger.debug(
                    "No API key provided for provider argument '%s'; skipping.",
                    arg,
                )
                continue

            provider_name = agent_config.PROVIDER_ARG_MAP.get(arg)

            logger.info("Adding API key for provider '%s'.", provider_name)

            provider_config_mgr.add_provider_key(
                provider_name,
                provider_api_key,
            )

        logger.info("Providers API keys configuration update completed.")

    def process(self, message: m.Message) -> None:
        """Process messages of type  v3.asset.domain_name
        Runs Subfinder on the domain name and emits back the findings.

        Args:
            message: The received message.
        """
        logger.info("processing message of selector : %s", message.selector)
        domain_name = message.data["name"]
        canonalized_domain = tld.get_tld(
            domain_name, as_object=True, fix_protocol=True, fail_silently=True
        )
        if canonalized_domain is None:
            return

        if self._emit_subdomains_as_assets is False:
            host = canonalized_domain.parsed_url.hostname
            if host is not None:
                self._emit_subdomains(host)
            return

        canonalized_domain = canonalized_domain.fld

        if self.set_add(agent_config.STORAGE_NAME, canonalized_domain) is True:
            with self._new_subfinder() as subfinder_handler:
                sub_domains = subfinder_handler.discover(domain_name)

                if self.args.get("max_subdomains") is not None:
                    sub_domains = sub_domains[: self.args.get("max_subdomains")]

                for sub in sub_domains:
                    logger.info("Found subdomain: %s", sub)
                    self.emit(selector="v3.asset.domain_name", data={"name": sub})

        else:
            logger.info("%s has already been processed. skipping for now.", domain_name)

    def _emit_subdomains(self, domain: str) -> None:
        """Emit the subdomains of the scanned domain name in one message, once per name.

        An empty answer is a real answer for the consumers of the message, so it is emitted only when it is
        confirmed (see `_is_empty_answer_confirmed`). An answer that is not confirmed is not emitted, and the name is
        not marked as processed, so that a later request of the same name looks it up again.
        """
        if self.set_is_member(agent_config.STORAGE_NAME, domain) is True:
            logger.info("%s has already been processed. skipping for now.", domain)
            return
        with self._new_subfinder() as subfinder_handler:
            found_names = subfinder_handler.discover(domain)
        if len(found_names) == 0 and self._is_empty_answer_confirmed(domain) is False:
            return
        # The name is marked only now that an answer is emitted. When several replicas look up the same name,
        # only the one that marks it first emits.
        if self.set_add(agent_config.STORAGE_NAME, domain) is False:
            logger.info("%s has already been processed. skipping for now.", domain)
            return
        subdomains = _subdomains_of(domain, found_names)
        max_subdomains = self.args.get("max_subdomains")
        if max_subdomains is not None:
            subdomains = subdomains[:max_subdomains]
        logger.info("Found %d subdomains of %s.", len(subdomains), domain)
        self.emit(
            selector="v3.fingerprint.domain_name.subdomains",
            data={"name": domain, "subdomains": subdomains},
        )

    def _is_empty_answer_confirmed(self, domain: str) -> bool:
        """Whether a domain Subfinder found nothing for really has no subdomain.

        Subfinder reports nothing, without any warning, when its only working source (thc) throttles it. Thc is asked
        once, for a single record: the empty answer is confirmed when it holds no record of the domain.

        Args:
            domain: The domain name Subfinder found nothing for.

        Returns:
            True when thc holds no record of the domain, False when it holds some or does not tell.
        """
        try:
            matching_records = thc.count_records(domain)
        except thc.ThcLookupError as e:
            logger.warning(
                "Subfinder found nothing for %s and thc could not confirm it (%s), not emitting an empty answer.",
                domain,
                e,
            )
            return False
        if matching_records != 0:
            logger.warning(
                "Subfinder found nothing for %s but thc holds %s records of it, the lookup was probably throttled, "
                "not emitting an empty answer.",
                domain,
                matching_records,
            )
            return False
        return True


if __name__ == "__main__":
    logger.info("starting agent ...")
    SubfinderAgent.main()
