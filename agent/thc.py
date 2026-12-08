"""Client of the thc.org subdomain lookup, used to tell a domain with no subdomain from a throttled lookup.

Subfinder reports "0 results" without any warning when thc throttles it (its thc source does not check the HTTP
status), so an empty answer of Subfinder is trusted only when thc itself says it holds no record of the domain.
"""

import requests

LOOKUP_URL: str = "https://ip.thc.org/api/v1/lookup/subdomains"
# The seconds the confirmation waits for thc.
TIMEOUT_SECONDS: int = 10


class ThcLookupError(Exception):
    """The lookup did not tell how many records thc holds under the domain."""


def count_records(domain: str) -> int:
    """Asks thc how many records it holds under a domain, with a page of one record to cost a single request.

    Args:
        domain: The domain name to look up.

    Returns:
        The `matching_records` thc reports, 0 when thc holds nothing under the domain.

    Raises:
        ThcLookupError: when the request fails, thc does not answer with HTTP 200, or the answer holds no count.
    """
    try:
        response = requests.post(
            LOOKUP_URL,
            json={"domain": domain, "page_state": "", "limit": 1},
            timeout=TIMEOUT_SECONDS,
        )
    except requests.exceptions.RequestException as e:
        raise ThcLookupError(f"the request failed: {e}") from e

    if response.status_code != 200:
        raise ThcLookupError(f"HTTP {response.status_code}")

    try:
        body = response.json()
    except ValueError as e:
        raise ThcLookupError("the answer is not valid JSON") from e

    matching_records = body.get("matching_records") if isinstance(body, dict) else None
    # A bool is an int in Python, `true` is not a count.
    if not isinstance(matching_records, int) or isinstance(matching_records, bool):
        raise ThcLookupError("the answer holds no integer `matching_records`")
    return matching_records
