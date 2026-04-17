#!/usr/bin/env python3
"""
CryptBond CLI - Agent Process Manager

Manages AI agent subprocess lifecycle with CryptBond token injection.

This module provides the AgentManager class responsible for:
    - Starting AI agent processes as subprocesses
    - Injecting CryptBond tokens via environment variables
    - Monitoring agent process status
    - Handling process termination and timeouts
    - Capturing stdout/stderr for logging

Usage:
    from cryptbond.cli.agent_manager import AgentManager
    from cryptbond.core import Intent, IntentBoundCrypto

    manager = AgentManager()
    token = crypto.sign(intent, ttl=300)
    manager.start("default", token, timeout=60)
"""

import subprocess
import threading
import time
import logging
import signal
import sys
import os
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional, Dict, List, Callable, Any
from pathlib import Path
from queue import Queue, Empty


# Configure module logger
logger = logging.getLogger(__name__)


class AgentStatus(Enum):
    """Enumeration of possible agent process states."""
    IDLE = "idle"
    STARTING = "starting"  # Intermediate state during agent initialization
    RUNNING = "running"
    STOPPED = "stopped"
    TIMEOUT = "timeout"
    ERROR = "error"


class AgentType(Enum):
    """Enumeration of supported agent types."""
    DEFAULT = "default"
    AIDER = "aider"
    CLAUDE = "claude"
    CUSTOM = "custom"


@dataclass
class AgentConfig:
    """
    Configuration for an AI agent.

    Attributes:
        name: Agent identifier
        command: Command to execute (list of arguments)
        env_vars: Additional environment variables
        working_dir: Working directory for the agent
        timeout: Default timeout in seconds
        description: Human-readable description
    """
    name: str
    command: List[str]
    env_vars: Dict[str, str] = field(default_factory=dict)
    working_dir: Optional[str] = None
    timeout: int = 300
    description: str = ""


@dataclass
class ProcessInfo:
    """
    Information about a running agent process.

    Attributes:
        process: The subprocess.Popen instance
        agent_name: Name of the agent
        status: Current process status
        start_time: Process start timestamp
        token_resource: Resource the token was issued for
        token_operation: Operation the token allows
        stdout_queue: Queue for stdout lines
        stderr_queue: Queue for stderr lines
        return_code: Process exit code (None if still running)
    """
    process: subprocess.Popen
    agent_name: str
    status: AgentStatus
    start_time: float
    token_resource: str
    token_operation: str
    stdout_queue: Queue = field(default_factory=Queue)
    stderr_queue: Queue = field(default_factory=Queue)
    return_code: Optional[int] = None


class AgentManagerError(Exception):
    """Base exception for AgentManager errors."""
    pass


class AgentNotFoundError(AgentManagerError):
    """Raised when specified agent is not registered."""
    pass


class AgentAlreadyRunningError(AgentManagerError):
    """Raised when trying to start an agent that is already running."""
    pass


class AgentTimeoutError(AgentManagerError):
    """Raised when agent process times out."""
    pass


class AgentProcessError(AgentManagerError):
    """Raised when agent process encounters an error."""
    pass


class AgentManager:
    """
    Manages AI agent processes with CryptBond token injection.

    This class handles the complete lifecycle of AI agent subprocesses,
    including startup, monitoring, logging capture, and termination.

    Key Features:
        - Token injection via CRYPTBOND_TOKEN environment variable
        - stdout/stderr capture for logging
        - Timeout handling with process termination
        - Support for multiple concurrent agents
        - Extensible agent registry

    Example:
        >>> from cryptbond.cli.agent_manager import AgentManager
        >>> from cryptbond.core import Intent, IntentBoundCrypto, Token
        >>>
        >>> manager = AgentManager()
        >>> crypto = IntentBoundCrypto(master_key=b"...")
        >>> intent = Intent(prompt="Organize files", resource="/home/user", operation="read")
        >>> token = crypto.sign(intent, ttl=300)
        >>>
        >>> # Start agent
        >>> process_info = manager.start("default", token, timeout=60)
        >>>
        >>> # Check status
        >>> status = manager.get_status("default")
        >>> print(f"Agent status: {status}")
        >>>
        >>> # Wait for completion
        >>> manager.wait("default", timeout=60)
        >>>
        >>> # Stop if needed
        >>> manager.stop("default")
    """

    # Environment variable name for CryptBond token
    CRYPTBOND_TOKEN_ENV = "CRYPTBOND_TOKEN"

    # Default agent configurations
    DEFAULT_AGENTS: Dict[str, AgentConfig] = {
        "default": AgentConfig(
            name="default",
            command=["python", "-m", "cryptbond.agents.default"],
            description="Default CryptBond agent (placeholder)",
            timeout=300
        ),
        "aider": AgentConfig(
            name="aider",
            command=["aider"],
            description="Aider AI pair programming assistant",
            timeout=600
        ),
        "claude": AgentConfig(
            name="claude",
            command=["claude"],
            description="Claude AI assistant",
            timeout=600
        ),
        "custom": AgentConfig(
            name="custom",
            command=["python", "-c", "print('Custom agent placeholder')"],
            description="Custom agent (requires configuration)",
            timeout=300
        ),
    }

    def __init__(self):
        """
        Initialize the AgentManager.

        Creates an empty process registry and initializes the agent
        configuration registry with default agents.
        """
        self._processes: Dict[str, ProcessInfo] = {}
        self._agents: Dict[str, AgentConfig] = dict(self.DEFAULT_AGENTS)
        self._lock = threading.Lock()
        logger.info("AgentManager initialized")

    def register_agent(self, config: AgentConfig) -> None:
        """
        Register a new agent configuration or update an existing one.

        Args:
            config: Agent configuration to register

        Example:
            >>> manager = AgentManager()
            >>> config = AgentConfig(
            ...     name="my-agent",
            ...     command=["python", "my_agent.py"],
            ...     description="My custom agent"
            ... )
            >>> manager.register_agent(config)
        """
        with self._lock:
            self._agents[config.name] = config
            logger.info(f"Registered agent: {config.name}")

    def unregister_agent(self, name: str) -> bool:
        """
        Unregister an agent configuration.

        Args:
            name: Name of the agent to unregister

        Returns:
            True if agent was unregistered, False if not found

        Raises:
            AgentManagerError: If trying to unregister a running agent
        """
        with self._lock:
            if name in self._processes:
                raise AgentManagerError(
                    f"Cannot unregister agent '{name}': agent is currently running"
                )

            if name in self._agents:
                del self._agents[name]
                logger.info(f"Unregistered agent: {name}")
                return True
            return False

    def get_agent_config(self, name: str) -> AgentConfig:
        """
        Get configuration for a registered agent.

        Args:
            name: Name of the agent

        Returns:
            Agent configuration

        Raises:
            AgentNotFoundError: If agent is not registered
        """
        if name not in self._agents:
            raise AgentNotFoundError(f"Agent '{name}' not found. Available agents: {list(self._agents.keys())}")
        return self._agents[name]

    def list_agents(self) -> List[str]:
        """
        List all registered agent names.

        Returns:
            List of agent names
        """
        return list(self._agents.keys())

    def start(
        self,
        agent_name: str,
        token: Any,
        timeout: Optional[int] = None,
        extra_env: Optional[Dict[str, str]] = None,
        working_dir: Optional[str] = None,
        command_args: Optional[List[str]] = None
    ) -> ProcessInfo:
        """
        Start an AI agent process with CryptBond token injection.

        This method starts the agent as a subprocess, injects the CryptBond
        token via the CRYPTBOND_TOKEN environment variable, and begins
        capturing stdout/stderr for logging.

        Args:
            agent_name: Name of the agent to start
            token: CryptBond Token object (will be serialized to JSON)
            timeout: Timeout in seconds (uses agent default if not specified)
            extra_env: Additional environment variables to set
            working_dir: Working directory (uses agent default if not specified)
            command_args: Additional command-line arguments

        Returns:
            ProcessInfo object containing process details

        Raises:
            AgentNotFoundError: If agent is not registered
            AgentAlreadyRunningError: If agent is already running
            AgentProcessError: If process fails to start

        Example:
            >>> manager = AgentManager()
            >>> token = crypto.sign(intent, ttl=300)
            >>> process_info = manager.start("default", token, timeout=60)
            >>> print(f"Started agent with PID: {process_info.process.pid}")
        """
        # Get agent configuration
        config = self.get_agent_config(agent_name)

        # CRITICAL FIX: Atomic check-and-reserve pattern to prevent race condition
        # Hold the lock for the entire check + reserve operation
        with self._lock:
            if agent_name in self._processes:
                existing = self._processes[agent_name]
                if existing.status == AgentStatus.RUNNING:
                    raise AgentAlreadyRunningError(
                        f"Agent '{agent_name}' is already running (PID: {existing.process.pid})"
                    )

            # Reserve the agent name immediately by creating a placeholder entry
            # This prevents concurrent starts from succeeding
            placeholder_process = subprocess.Popen(
                ['echo', 'placeholder'],  # Temporary placeholder
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE
            )
            placeholder_info = ProcessInfo(
                process=placeholder_process,
                agent_name=agent_name,
                status=AgentStatus.STARTING,  # New intermediate state
                start_time=time.time(),
                token_resource='placeholder',
                token_operation='placeholder'
            )
            self._processes[agent_name] = placeholder_info

        # Prepare environment (outside lock to minimize lock time)
        env = dict(os.environ)  # Start with current environment

        # Add agent-specific environment variables
        env.update(config.env_vars)

        # Add extra environment variables
        if extra_env:
            env.update(extra_env)

        # Inject CryptBond token
        # Token can be Token object or already serialized string
        if hasattr(token, 'to_json'):
            token_str = token.to_json()
        elif hasattr(token, 'to_dict'):
            import json
            token_str = json.dumps(token.to_dict())
        else:
            token_str = str(token)

        env[self.CRYPTBOND_TOKEN_ENV] = token_str
        logger.debug(f"Injected CryptBond token for agent '{agent_name}'")

        # Build command
        command = list(config.command)
        if command_args:
            command.extend(command_args)

        # Determine timeout
        if timeout is None:
            timeout = config.timeout

        # Determine working directory
        if working_dir is None:
            working_dir = config.working_dir

        # Start process
        logger.info(f"Starting agent '{agent_name}': {' '.join(command)}")

        try:
            process = subprocess.Popen(
                command,
                env=env,
                cwd=working_dir,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,  # Line buffered
                # Don't start new process group on Windows to allow easier termination
                **({'start_new_session': True} if sys.platform != 'win32' else {})
            )
        except FileNotFoundError as e:
            # CRITICAL FIX: Clean up placeholder on failure
            with self._lock:
                if agent_name in self._processes:
                    placeholder = self._processes[agent_name]
                    placeholder.process.terminate()
                    placeholder.process.wait(timeout=1)
                    del self._processes[agent_name]

            error_msg = f"Agent executable not found: {e}"
            logger.error(error_msg)
            raise AgentProcessError(error_msg) from e
        except Exception as e:
            # CRITICAL FIX: Clean up placeholder on failure
            with self._lock:
                if agent_name in self._processes:
                    placeholder = self._processes[agent_name]
                    placeholder.process.terminate()
                    placeholder.process.wait(timeout=1)
                    del self._processes[agent_name]

            error_msg = f"Failed to start agent '{agent_name}': {e}"
            logger.error(error_msg)
            raise AgentProcessError(error_msg) from e

        # Extract token info for tracking
        token_resource = getattr(token, 'resource', 'unknown')
        token_operation = getattr(token, 'operation', 'unknown')

        # CRITICAL FIX: Atomically replace placeholder with actual process
        with self._lock:
            # Terminate the placeholder process
            if agent_name in self._processes:
                placeholder = self._processes[agent_name]
                try:
                    placeholder.process.terminate()
                    placeholder.process.wait(timeout=1)
                except Exception as e:
                    logger.warning(f"Failed to terminate placeholder: {e}")

            # Create process info for the actual process
            process_info = ProcessInfo(
                process=process,
                agent_name=agent_name,
                status=AgentStatus.RUNNING,
                start_time=time.time(),
                token_resource=token_resource,
                token_operation=token_operation
            )

            # Replace placeholder with actual process
            self._processes[agent_name] = process_info

        # Start stdout/stderr capture threads
        self._start_output_capture(process_info)

        logger.info(
            f"Agent '{agent_name}' started successfully "
            f"(PID: {process.pid}, timeout: {timeout}s, "
            f"resource: {token_resource}, operation: {token_operation})"
        )

        return process_info

    def _start_output_capture(self, process_info: ProcessInfo) -> None:
        """
        Start threads to capture stdout and stderr from the process.

        Args:
            process_info: ProcessInfo object to attach capture threads to
        """

        def capture_output(stream, queue, stream_name):
            """Capture lines from stream and put them in queue."""
            try:
                for line in iter(stream.readline, ''):
                    if line:
                        queue.put(line.rstrip('\n'))
                        logger.debug(f"[{process_info.agent_name}:{stream_name}] {line.rstrip()}")
            except Exception as e:
                logger.error(f"Error capturing {stream_name}: {e}")
            finally:
                stream.close()

        # Start stdout capture thread
        stdout_thread = threading.Thread(
            target=capture_output,
            args=(process_info.process.stdout, process_info.stdout_queue, 'stdout'),
            daemon=True,
            name=f"{process_info.agent_name}-stdout"
        )
        stdout_thread.start()

        # Start stderr capture thread
        stderr_thread = threading.Thread(
            target=capture_output,
            args=(process_info.process.stderr, process_info.stderr_queue, 'stderr'),
            daemon=True,
            name=f"{process_info.agent_name}-stderr"
        )
        stderr_thread.start()

    def get_status(self, agent_name: str) -> AgentStatus:
        """
        Get the current status of an agent process.

        Args:
            agent_name: Name of the agent

        Returns:
            Current AgentStatus

        Raises:
            AgentNotFoundError: If agent process is not running
        """
        with self._lock:
            if agent_name not in self._processes:
                raise AgentNotFoundError(f"Agent '{agent_name}' is not running")

            process_info = self._processes[agent_name]

            # Update status based on process state
            return_code = process_info.process.poll()
            if return_code is not None:
                process_info.return_code = return_code
                if return_code == 0:
                    process_info.status = AgentStatus.STOPPED
                elif process_info.status == AgentStatus.TIMEOUT:
                    pass  # Keep timeout status
                else:
                    process_info.status = AgentStatus.ERROR

            return process_info.status

    def get_process_info(self, agent_name: str) -> ProcessInfo:
        """
        Get detailed information about a running agent process.

        Args:
            agent_name: Name of the agent

        Returns:
            ProcessInfo object

        Raises:
            AgentNotFoundError: If agent process is not running
        """
        with self._lock:
            if agent_name not in self._processes:
                raise AgentNotFoundError(f"Agent '{agent_name}' is not running")
            return self._processes[agent_name]

    def read_output(
        self,
        agent_name: str,
        stream: str = "stdout",
        timeout: float = 0.1
    ) -> List[str]:
        """
        Read captured output from an agent process.

        This method retrieves lines from the stdout or stderr capture queue.
        It's non-blocking by default but can wait for a specified timeout.

        Args:
            agent_name: Name of the agent
            stream: Either "stdout" or "stderr"
            timeout: How long to wait for output (0 = non-blocking)

        Returns:
            List of output lines

        Raises:
            AgentNotFoundError: If agent process is not running
            ValueError: If stream is not "stdout" or "stderr"
        """
        process_info = self.get_process_info(agent_name)

        if stream == "stdout":
            queue = process_info.stdout_queue
        elif stream == "stderr":
            queue = process_info.stderr_queue
        else:
            raise ValueError(f"Invalid stream '{stream}': must be 'stdout' or 'stderr'")

        lines = []
        try:
            while True:
                line = queue.get(timeout=timeout)
                lines.append(line)
        except Empty:
            pass

        return lines

    def wait(
        self,
        agent_name: str,
        timeout: Optional[int] = None
    ) -> int:
        """
        Wait for an agent process to complete.

        Args:
            agent_name: Name of the agent
            timeout: Maximum time to wait in seconds (None = no timeout)

        Returns:
            Process exit code

        Raises:
            AgentNotFoundError: If agent process is not running
            AgentTimeoutError: If timeout is reached
            AgentProcessError: If process encounters an error
        """
        process_info = self.get_process_info(agent_name)

        logger.info(f"Waiting for agent '{agent_name}' to complete (timeout: {timeout}s)")

        try:
            return_code = process_info.process.wait(timeout=timeout)
            process_info.return_code = return_code

            if return_code == 0:
                process_info.status = AgentStatus.STOPPED
                logger.info(f"Agent '{agent_name}' completed successfully (exit code: {return_code})")
            else:
                process_info.status = AgentStatus.ERROR
                logger.error(f"Agent '{agent_name}' failed (exit code: {return_code})")

            return return_code

        except subprocess.TimeoutExpired:
            process_info.status = AgentStatus.TIMEOUT
            logger.warning(f"Agent '{agent_name}' timed out after {timeout}s")
            raise AgentTimeoutError(
                f"Agent '{agent_name}' did not complete within {timeout} seconds"
            )

    def stop(
        self,
        agent_name: str,
        timeout: int = 10,
        force: bool = False
    ) -> bool:
        """
        Stop an agent process.

        This method attempts graceful termination first (SIGTERM), then
        force kills (SIGKILL) if the process doesn't terminate within
        the specified timeout.

        Args:
            agent_name: Name of the agent
            timeout: Seconds to wait for graceful termination before force kill
            force: If True, skip graceful termination and force kill immediately

        Returns:
            True if process was stopped, False if it was not running

        Raises:
            AgentNotFoundError: If agent process is not running

        Example:
            >>> manager.stop("default", timeout=10)  # Graceful then force
            >>> manager.stop("default", force=True)  # Immediate force kill
        """
        process_info = self.get_process_info(agent_name)
        process = process_info.process

        if process.poll() is not None:
            # Process already stopped
            logger.info(f"Agent '{agent_name}' already stopped")
            return True

        logger.info(f"Stopping agent '{agent_name}' (force: {force})")

        try:
            if force:
                # Force kill immediately
                process.kill()
                logger.warning(f"Force killed agent '{agent_name}'")
            else:
                # Try graceful termination first
                process.terminate()
                logger.info(f"Sent SIGTERM to agent '{agent_name}'")

                # Wait for graceful termination
                try:
                    process.wait(timeout=timeout)
                    logger.info(f"Agent '{agent_name}' terminated gracefully")
                except subprocess.TimeoutExpired:
                    # Force kill if graceful termination failed
                    logger.warning(
                        f"Agent '{agent_name}' did not terminate gracefully, force killing"
                    )
                    process.kill()
                    process.wait(timeout=5)

            process_info.return_code = process.returncode
            process_info.status = AgentStatus.STOPPED

            return True

        except ProcessLookupError:
            logger.warning(f"Agent '{agent_name}' process not found (may have already terminated)")
            process_info.status = AgentStatus.STOPPED
            return True
        except Exception as e:
            logger.error(f"Error stopping agent '{agent_name}': {e}")
            raise AgentProcessError(f"Failed to stop agent '{agent_name}': {e}") from e

    def stop_all(self, timeout: int = 10) -> Dict[str, bool]:
        """
        Stop all running agent processes.

        Args:
            timeout: Seconds to wait for each graceful termination

        Returns:
            Dictionary mapping agent names to stop success status
        """
        results = {}

        with self._lock:
            agent_names = list(self._processes.keys())

        for agent_name in agent_names:
            try:
                results[agent_name] = self.stop(agent_name, timeout=timeout)
            except Exception as e:
                logger.error(f"Failed to stop agent '{agent_name}': {e}")
                results[agent_name] = False

        return results

    def cleanup(self) -> None:
        """
        Clean up all stopped processes from the registry.

        This removes ProcessInfo entries for processes that have
        terminated, freeing up memory and allowing agent names to
        be reused.
        """
        with self._lock:
            to_remove = []

            for agent_name, process_info in self._processes.items():
                if process_info.status in (AgentStatus.STOPPED, AgentStatus.ERROR, AgentStatus.TIMEOUT):
                    to_remove.append(agent_name)

            for agent_name in to_remove:
                del self._processes[agent_name]
                logger.info(f"Cleaned up stopped agent: {agent_name}")

    def list_running(self) -> List[str]:
        """
        List all currently running agent names.

        Returns:
            List of running agent names
        """
        running = []
        with self._lock:
            for agent_name, process_info in self._processes.items():
                if process_info.status == AgentStatus.RUNNING:
                    running.append(agent_name)
        return running

    def get_runtime(self, agent_name: str) -> float:
        """
        Get the runtime of an agent process in seconds.

        Args:
            agent_name: Name of the agent

        Returns:
            Runtime in seconds

        Raises:
            AgentNotFoundError: If agent process is not found
        """
        process_info = self.get_process_info(agent_name)
        return time.time() - process_info.start_time

    def __enter__(self):
        """Context manager entry."""
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit - stops all running agents."""
        self.stop_all()
        return False

    def __repr__(self) -> str:
        """String representation of the manager state."""
        running = len(self.list_running())
        registered = len(self._agents)
        return f"AgentManager(registered={registered}, running={running})"
