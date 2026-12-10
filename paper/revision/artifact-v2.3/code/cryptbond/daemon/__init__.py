"""CryptBond Daemon - Key Isolation Service.

Provides a separate process that holds the master key and performs
cryptographic operations via IPC, preventing the AI agent from
accessing the key.
"""

from cryptbond.daemon.server import CryptBondDaemon
from cryptbond.daemon.client import CryptBondDaemonClient
from cryptbond.daemon.protocol import ConfirmationAuthority, DaemonRequest, DaemonResponse

__all__ = ['CryptBondDaemon', 'CryptBondDaemonClient', 'ConfirmationAuthority', 'DaemonRequest', 'DaemonResponse']
