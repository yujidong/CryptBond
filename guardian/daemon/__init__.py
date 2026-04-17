"""CryptBond Daemon - Key Isolation Service.

Provides a separate process that holds the master key and performs
cryptographic operations via IPC, preventing the AI agent from
accessing the key.
"""

from guardian.daemon.server import CryptBondDaemon
from guardian.daemon.client import CryptBondDaemonClient
from guardian.daemon.protocol import DaemonRequest, DaemonResponse

__all__ = ['CryptBondDaemon', 'CryptBondDaemonClient', 'DaemonRequest', 'DaemonResponse']
