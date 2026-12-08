"""Unittests for the thc subdomain lookup."""

from collections.abc import Callable

import pytest
import requests
from pytest_mock import plugin

from agent import thc


def testCountRecords_whenThcHoldsNoRecord_returnsZero(
    mocker: plugin.MockerFixture,
    thc_response: Callable[[int, bytes], requests.Response],
) -> None:
    """Thc answers HTTP 200 with a `matching_records` of 0 for a domain it knows nothing about."""
    mocker.patch(
        "agent.thc.requests.post",
        return_value=thc_response(
            200,
            b'{"comment":"Free Service!, Do not abuse","processed_domain":"somedomain.com",'
            b'"matching_records":0,"domains":[],"next_page_state":""}',
        ),
    )

    assert thc.count_records("somedomain.com") == 0


def testCountRecords_whenThcHoldsRecords_returnsTheMatchingRecords(
    mocker: plugin.MockerFixture,
    thc_response: Callable[[int, bytes], requests.Response],
) -> None:
    mocker.patch(
        "agent.thc.requests.post",
        return_value=thc_response(
            200,
            b'{"comment":"Free Service!, Do not abuse","processed_domain":"somedomain.com",'
            b'"matching_records":800,"domains":[{"domain":"somedomain.com","last_seen_on":"2026-12-08"}],'
            b'"next_page_state":"000155f07ffffffef07ffffffe"}',
        ),
    )

    assert thc.count_records("somedomain.com") == 800


def testCountRecords_always_asksForASinglePageOfOneRecordWithATimeout(
    mocker: plugin.MockerFixture,
    thc_response: Callable[[int, bytes], requests.Response],
) -> None:
    """The confirmation costs one request of the rate limited thc API, and never waits for it for long."""
    post_mock = mocker.patch(
        "agent.thc.requests.post",
        return_value=thc_response(200, b'{"matching_records":0}'),
    )

    thc.count_records("www.somedomain.com")

    post_mock.assert_called_once_with(
        "https://ip.thc.org/api/v1/lookup/subdomains",
        json={"domain": "www.somedomain.com", "page_state": "", "limit": 1},
        timeout=10,
    )


@pytest.mark.parametrize(
    "status_code, content",
    [
        pytest.param(
            429, b'{"status":"error","error":"rate limit exceeded"}', id="throttled"
        ),
        pytest.param(
            400, b'{"status":"error","error":"invalid domain"}', id="invalid-domain"
        ),
        pytest.param(500, b"", id="server-error"),
        pytest.param(
            204, b'{"matching_records":0}', id="success-other-than-200-with-a-count"
        ),
    ],
)
def testCountRecords_whenStatusIsNot200_raisesALookupError(
    mocker: plugin.MockerFixture,
    thc_response: Callable[[int, bytes], requests.Response],
    status_code: int,
    content: bytes,
) -> None:
    mocker.patch(
        "agent.thc.requests.post",
        return_value=thc_response(status_code, content),
    )

    with pytest.raises(thc.ThcLookupError, match=f"HTTP {status_code}"):
        thc.count_records("somedomain.com")


@pytest.mark.parametrize(
    "error",
    [
        pytest.param(requests.exceptions.Timeout("timed out"), id="timeout"),
        pytest.param(
            requests.exceptions.ConnectionError("connection refused"),
            id="connection-error",
        ),
        pytest.param(requests.exceptions.SSLError("bad certificate"), id="ssl-error"),
    ],
)
def testCountRecords_whenTheRequestFails_raisesALookupError(
    mocker: plugin.MockerFixture, error: requests.exceptions.RequestException
) -> None:
    mocker.patch("agent.thc.requests.post", side_effect=error)

    with pytest.raises(thc.ThcLookupError, match="the request failed"):
        thc.count_records("somedomain.com")


def testCountRecords_whenTheAnswerIsNotJson_raisesALookupError(
    mocker: plugin.MockerFixture,
    thc_response: Callable[[int, bytes], requests.Response],
) -> None:
    mocker.patch(
        "agent.thc.requests.post",
        return_value=thc_response(200, b"<html>Bad gateway</html>"),
    )

    with pytest.raises(thc.ThcLookupError, match="not valid JSON"):
        thc.count_records("somedomain.com")


@pytest.mark.parametrize(
    "content",
    [
        pytest.param(b'{"domains":[],"next_page_state":""}', id="missing"),
        pytest.param(b'{"matching_records":null}', id="null"),
        pytest.param(b'{"matching_records":"0"}', id="string"),
        pytest.param(b'{"matching_records":0.0}', id="float"),
        pytest.param(b'{"matching_records":false}', id="bool"),
        pytest.param(b"[0]", id="not-an-object"),
        pytest.param(b"null", id="null-body"),
    ],
)
def testCountRecords_whenTheAnswerHoldsNoIntegerCount_raisesALookupError(
    mocker: plugin.MockerFixture,
    thc_response: Callable[[int, bytes], requests.Response],
    content: bytes,
) -> None:
    mocker.patch(
        "agent.thc.requests.post",
        return_value=thc_response(200, content),
    )

    with pytest.raises(thc.ThcLookupError, match="no integer `matching_records`"):
        thc.count_records("somedomain.com")
