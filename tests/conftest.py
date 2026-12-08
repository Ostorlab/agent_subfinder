"""Pytest fixtures for the Subfinder agent"""

import json
import pathlib
import socket
from collections.abc import Callable

import pytest
import requests
from ostorlab.agent import definitions as agent_definitions
from ostorlab.agent.message import message
from ostorlab.runtimes import definitions as runtime_definitions
from ostorlab.utils import definitions as utils_definitions
from pytest_mock import plugin

from agent import subfinder_agent


def _healthcheck_port() -> int:
    """A free port for the healthcheck server of an agent. The server of an agent stays up after its test, a port
    drawn at random twice, or taken by another program, makes the next agent fail to start."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("0.0.0.0", 0))
        return probe.getsockname()[1]


@pytest.fixture(autouse=True)
def fixture_no_thc_request(mocker: plugin.MockerFixture) -> None:
    """The unit tests never reach the real thc API: a request fails, unless the test patches the answer."""
    mocker.patch(
        "agent.thc.requests.post",
        side_effect=requests.exceptions.ConnectionError("no network in unit tests"),
    )


@pytest.fixture
def thc_response() -> Callable[[int, bytes], requests.Response]:
    """Builds the answer of thc with a status code and a raw body."""

    def _build(status_code: int, content: bytes) -> requests.Response:
        response = requests.Response()
        response.status_code = status_code
        response._content = content
        return response

    return _build


@pytest.fixture(scope="function", name="subfinder_agent")
def fixture_subfinder_agent():
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
        settings = runtime_definitions.AgentSettings(
            key="agent/ostorlab/subfinder",
            bus_url="NA",
            bus_exchange_topic="NA",
            args=[],
            healthcheck_port=_healthcheck_port(),
            redis_url="redis://guest:guest@localhost:6379",
        )

        agent = subfinder_agent.SubfinderAgent(definition, settings)
        return agent


@pytest.fixture(scope="function", name="subfinder_agent_max_subdomains")
def fixture_subfinder_agent_max_subdomains():
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
        settings = runtime_definitions.AgentSettings(
            key="agent/ostorlab/subfinder",
            bus_url="NA",
            bus_exchange_topic="NA",
            args=[
                utils_definitions.Arg(
                    name="max_subdomains", type="int", value=json.dumps(2).encode()
                )
            ],
            healthcheck_port=_healthcheck_port(),
            redis_url="redis://guest:guest@localhost:6379",
        )

        agent = subfinder_agent.SubfinderAgent(definition, settings)
        return agent


@pytest.fixture
def subfinder_definition() -> agent_definitions.AgentDefinition:
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
        definition.args = [
            {
                "name": "virustotal_api_key",
                "value": "Justrandomvalue",
                "type": "string",
            },
        ]
        return definition


@pytest.fixture
def subfinder_settings() -> runtime_definitions.AgentSettings:
    settings = runtime_definitions.AgentSettings(
        key="agent/ostorlab/subfinder",
        bus_url="NA",
        bus_exchange_topic="NA",
        args=[],
        healthcheck_port=_healthcheck_port(),
        redis_url="redis://guest:guest@localhost:6379",
    )
    return settings


@pytest.fixture
def active_enumeration_subfinder() -> subfinder_agent.SubfinderAgent:
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
        settings = runtime_definitions.AgentSettings(
            key="agent/ostorlab/subfinder",
            bus_url="NA",
            bus_exchange_topic="NA",
            args=[
                utils_definitions.Arg(
                    name="use_all_sources",
                    type="boolean",
                    value=json.dumps(True).encode(),
                ),
                utils_definitions.Arg(
                    name="active_only", type="boolean", value=json.dumps(True).encode()
                ),
            ],
            healthcheck_port=_healthcheck_port(),
            redis_url="redis://guest:guest@localhost:6379",
        )

        agent = subfinder_agent.SubfinderAgent(definition, settings)
        return agent


@pytest.fixture
def assets_subfinder_agent() -> subfinder_agent.SubfinderAgent:
    """Subfinder agent that emits each subdomain as an asset."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
        settings = runtime_definitions.AgentSettings(
            key="agent/ostorlab/subfinder",
            bus_url="NA",
            bus_exchange_topic="NA",
            args=[
                utils_definitions.Arg(
                    name="emit_subdomains_as_assets",
                    type="boolean",
                    value=json.dumps(True).encode(),
                ),
            ],
            healthcheck_port=_healthcheck_port(),
            redis_url="redis://guest:guest@localhost:6379",
        )
        return subfinder_agent.SubfinderAgent(definition, settings)


@pytest.fixture
def grouped_subfinder_agent() -> subfinder_agent.SubfinderAgent:
    """Subfinder agent that emits the subdomains in one fingerprint message."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
        settings = runtime_definitions.AgentSettings(
            key="agent/ostorlab/subfinder",
            bus_url="NA",
            bus_exchange_topic="NA",
            args=[
                utils_definitions.Arg(
                    name="emit_subdomains_as_assets",
                    type="boolean",
                    value=json.dumps(False).encode(),
                ),
            ],
            healthcheck_port=_healthcheck_port(),
            redis_url="redis://guest:guest@localhost:6379",
        )
        return subfinder_agent.SubfinderAgent(definition, settings)


@pytest.fixture
def grouped_subfinder_agent_max_subdomains() -> subfinder_agent.SubfinderAgent:
    """Subfinder agent that emits at most 2 subdomains in one fingerprint message."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
        settings = runtime_definitions.AgentSettings(
            key="agent/ostorlab/subfinder",
            bus_url="NA",
            bus_exchange_topic="NA",
            args=[
                utils_definitions.Arg(
                    name="emit_subdomains_as_assets",
                    type="boolean",
                    value=json.dumps(False).encode(),
                ),
                utils_definitions.Arg(
                    name="max_subdomains", type="int", value=json.dumps(2).encode()
                ),
            ],
            healthcheck_port=_healthcheck_port(),
            redis_url="redis://guest:guest@localhost:6379",
        )
        return subfinder_agent.SubfinderAgent(definition, settings)


@pytest.fixture
def excluded_sources_subfinder_agent() -> subfinder_agent.SubfinderAgent:
    """Subfinder agent that does not query the `leakix` and `reconeer` sources."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
        settings = runtime_definitions.AgentSettings(
            key="agent/ostorlab/subfinder",
            bus_url="NA",
            bus_exchange_topic="NA",
            args=[
                utils_definitions.Arg(
                    name="excluded_sources",
                    type="array",
                    value=json.dumps(["leakix", "reconeer"]).encode(),
                ),
            ],
            healthcheck_port=_healthcheck_port(),
            redis_url="redis://guest:guest@localhost:6379",
        )
        return subfinder_agent.SubfinderAgent(definition, settings)


@pytest.fixture
def grouped_excluded_sources_subfinder_agent() -> subfinder_agent.SubfinderAgent:
    """Subfinder agent that emits one fingerprint message and does not query `leakix` and `reconeer`."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
        settings = runtime_definitions.AgentSettings(
            key="agent/ostorlab/subfinder",
            bus_url="NA",
            bus_exchange_topic="NA",
            args=[
                utils_definitions.Arg(
                    name="emit_subdomains_as_assets",
                    type="boolean",
                    value=json.dumps(False).encode(),
                ),
                utils_definitions.Arg(
                    name="excluded_sources",
                    type="array",
                    value=json.dumps(["leakix", "reconeer"]).encode(),
                ),
            ],
            healthcheck_port=_healthcheck_port(),
            redis_url="redis://guest:guest@localhost:6379",
        )
        return subfinder_agent.SubfinderAgent(definition, settings)


@pytest.fixture
def max_time_subfinder_agent() -> subfinder_agent.SubfinderAgent:
    """Subfinder agent that emits each subdomain as an asset and stops enumerating a domain after 1 minute."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
        settings = runtime_definitions.AgentSettings(
            key="agent/ostorlab/subfinder",
            bus_url="NA",
            bus_exchange_topic="NA",
            args=[
                utils_definitions.Arg(
                    name="max_time_minutes",
                    type="number",
                    value=json.dumps(1).encode(),
                ),
            ],
            healthcheck_port=_healthcheck_port(),
            redis_url="redis://guest:guest@localhost:6379",
        )
        return subfinder_agent.SubfinderAgent(definition, settings)


@pytest.fixture
def grouped_max_time_subfinder_agent() -> subfinder_agent.SubfinderAgent:
    """Subfinder agent that emits one fingerprint message and stops enumerating a domain after 1 minute."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
        settings = runtime_definitions.AgentSettings(
            key="agent/ostorlab/subfinder",
            bus_url="NA",
            bus_exchange_topic="NA",
            args=[
                utils_definitions.Arg(
                    name="emit_subdomains_as_assets",
                    type="boolean",
                    value=json.dumps(False).encode(),
                ),
                utils_definitions.Arg(
                    name="max_time_minutes",
                    type="number",
                    value=json.dumps(1).encode(),
                ),
            ],
            healthcheck_port=_healthcheck_port(),
            redis_url="redis://guest:guest@localhost:6379",
        )
        return subfinder_agent.SubfinderAgent(definition, settings)


@pytest.fixture
def zero_max_time_subfinder_agent() -> subfinder_agent.SubfinderAgent:
    """Subfinder agent set with a time limit of 0 minute, below the minimum Subfinder accepts."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
        settings = runtime_definitions.AgentSettings(
            key="agent/ostorlab/subfinder",
            bus_url="NA",
            bus_exchange_topic="NA",
            args=[
                utils_definitions.Arg(
                    name="max_time_minutes",
                    type="number",
                    value=json.dumps(0).encode(),
                ),
            ],
            healthcheck_port=_healthcheck_port(),
            redis_url="redis://guest:guest@localhost:6379",
        )
        return subfinder_agent.SubfinderAgent(definition, settings)


@pytest.fixture
def domain_message() -> message.Message:
    return message.Message.from_data(
        selector="v3.asset.domain_name", data={"name": "somedomain.com"}
    )


@pytest.fixture
def www_domain_message() -> message.Message:
    return message.Message.from_data(
        selector="v3.asset.domain_name", data={"name": "www.somedomain.com"}
    )
