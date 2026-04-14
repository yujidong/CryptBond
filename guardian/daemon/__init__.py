"""Guardian Daemon - Key Isolation Service.

Provides a separate process that holds the master key and performs
cryptographic operations via IPC, preventing the AI agent from
accessing the key.
"""

from guardian.daemon.server import GuardianDaemon
from guardian.daemon.client import GuardianDaemonClient
from guardian.daemon.protocol import DaemonRequest, DaemonResponse

__all__ = ['GuardianDaemon', 'GuardianDaemonClient', 'DaemonRequest', 'DaemonResponse']
