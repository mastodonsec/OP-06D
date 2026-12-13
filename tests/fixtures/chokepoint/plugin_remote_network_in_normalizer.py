# SPDX-License-Identifier: AGPL-3.0-or-later
"""Gate chokepoint test fixture: a long-running plugin whose normalizer uses the network.

Negative fixture: the remote handle may connect, but the normalizer is not a
remote scope, so its connection must fail the network check. Parsed, never
imported.
"""

from op06d.remote import RemoteHandle
from op06d.toolplugin import LongRunning


class GmpHandle(RemoteHandle):
    def status(self):
        import socket

        return socket.create_connection(("scanner.example", 9390))


def normalize(findings, *, provenance, in_scope=None, severity_mapping=None):
    import socket

    socket.create_connection(("scanner.example", 9390))  # looking a result up on the service: not allowed
    return [], []


def stop_left_task(request):
    return "stopped"


LONG = LongRunning(handle_factory=GmpHandle, min_run_seconds=600, stop_lead_seconds=120,
                   rate_mapping=lambda intensity: {"max_hosts": 1}, rate_floor=5, recovery_stop=stop_left_task)
