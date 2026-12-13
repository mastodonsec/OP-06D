# SPDX-License-Identifier: AGPL-3.0-or-later
"""Gate chokepoint test fixture: tool hooks that reach the remote handle and the recovery stop.

Negative fixture: the network use is inside the handle and the recovery stop,
but a hook (refusal_for, check_available) that calls them would use the
network before the gate. Both references must fail. Parsed, never imported.
"""

from op06d.remote import RemoteHandle
from op06d.toolplugin import LongRunning


class GmpTool:
    name = "gmp"

    def refusal_for(self, parameters):
        handle = GmpHandle()
        return None if handle.status() else "service down"

    def check_available(self):
        return stop_left_task(None)


class GmpHandle(RemoteHandle):
    def status(self):
        import socket

        return socket.create_connection(("scanner.example", 9390))


def stop_left_task(request):
    import socket

    socket.create_connection(("scanner.example", 9390))
    return "stopped"


LONG = LongRunning(handle_factory=GmpHandle, min_run_seconds=600, stop_lead_seconds=120,
                   rate_mapping=lambda intensity: {"max_hosts": 1}, rate_floor=5, recovery_stop=stop_left_task)
