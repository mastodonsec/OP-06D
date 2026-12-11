# SPDX-License-Identifier: AGPL-3.0-or-later
"""Gate chokepoint test fixture: only tools and the allowlisted functions use the network.

Negative fixture for tests/test_gate_chokepoint.py, checked as report.py: the
report fetches a logo over HTTP. Parsed, never imported.
"""


def fetch_logo(url):
    import urllib.request

    with urllib.request.urlopen(url, timeout=5) as resp:
        return resp.read()
