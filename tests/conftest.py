"""Pytest fixtures for the Subfinder agent"""

import json
import pathlib
import random

import pytest
from ostorlab.agent import definitions as agent_definitions
from ostorlab.agent.message import message
from ostorlab.runtimes import definitions as runtime_definitions
from ostorlab.utils import definitions as utils_definitions

from agent import subfinder_agent


@pytest.fixture(scope="function", name="subfinder_agent")
def fixture_subfinder_agent():
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
        settings = runtime_definitions.AgentSettings(
            key="agent/ostorlab/subfinder",
            bus_url="NA",
            bus_exchange_topic="NA",
            args=[],
            healthcheck_port=random.randint(5000, 6000),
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
            healthcheck_port=random.randint(5000, 6000),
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
        healthcheck_port=random.randint(5000, 6000),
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
            healthcheck_port=random.randint(5000, 6000),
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
            healthcheck_port=random.randint(5000, 6000),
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
            healthcheck_port=random.randint(5000, 6000),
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
            healthcheck_port=random.randint(5000, 6000),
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
            healthcheck_port=random.randint(5000, 6000),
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
            healthcheck_port=random.randint(5000, 6000),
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
