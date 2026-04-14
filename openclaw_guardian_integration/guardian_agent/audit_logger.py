#!/usr/bin/env python3
"""
Guardian Audit Logger
Handles audit log storage, rotation, and retrieval
"""
import os
import json
import logging
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Optional, Any
from collections import deque
import threading
import zipfile


class AuditLogger:
    """Manages audit log storage with rotation and querying capabilities"""

    def __init__(self, log_dir: str = "/var/log/guardian", max_size_mb: int = 100, max_files: int = 10):
        """
        Initialize audit logger

        Args:
            log_dir: Directory to store audit logs
            max_size_mb: Maximum size of each log file in MB before rotation
            max_files: Maximum number of rotated log files to keep
        """
        self.log_dir = Path(log_dir)
        self.max_size_bytes = max_size_mb * 1024 * 1024
        self.max_files = max_files
        self.current_log_file = self.log_dir / "audit.log"
        self.lock = threading.Lock()

        # Ensure log directory exists
        self.log_dir.mkdir(parents=True, exist_ok=True)

        # Setup logging
        self.logger = logging.getLogger(__name__)
        self.logger.setLevel(logging.INFO)

        # Buffer for recent logs (for quick access)
        self.recent_logs = deque(maxlen=1000)

    def log_operation(
        self,
        operation: str,
        resource: str,
        session_id: str,
        user_prompt: str,
        decision: str,
        reason: str,
        risk_level: str,
        metadata: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        Log a file operation event

        Args:
            operation: Operation type (read/write/delete)
            resource: File path being accessed
            session_id: Session identifier
            user_prompt: User's prompt that triggered the operation
            decision: Decision result (allowed/denied/pending)
            reason: Reason for the decision
            risk_level: Risk level (low/medium/high/critical)
            metadata: Additional metadata

        Returns:
            The created log entry
        """
        timestamp = datetime.utcnow().isoformat() + "Z"

        log_entry = {
            "timestamp": timestamp,
            "operation": operation,
            "resource": resource,
            "session_id": session_id,
            "user_prompt": user_prompt,
            "decision": decision,
            "reason": reason,
            "risk_level": risk_level,
            "metadata": metadata or {}
        }

        with self.lock:
            # Check if rotation is needed
            if self._should_rotate():
                self._rotate_log()

            # Write to log file (JSON Lines format)
            try:
                with open(self.current_log_file, 'a', encoding='utf-8') as f:
                    f.write(json.dumps(log_entry, ensure_ascii=False) + '\n')

                # Add to recent logs buffer
                self.recent_logs.append(log_entry)

                self.logger.info(f"Logged operation: {operation} on {resource} - {decision}")

            except Exception as e:
                self.logger.error(f"Failed to write audit log: {e}")
                raise

        return log_entry

    def _should_rotate(self) -> bool:
        """Check if log rotation is needed"""
        if not self.current_log_file.exists():
            return False

        file_size = self.current_log_file.stat().st_size
        return file_size >= self.max_size_bytes

    def _rotate_log(self):
        """Rotate the current log file"""
        if not self.current_log_file.exists():
            return

        timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        rotated_file = self.log_dir / f"audit_{timestamp}.log"

        try:
            # Rename current log file
            self.current_log_file.rename(rotated_file)

            # Compress old log file
            self._compress_log(rotated_file)

            # Clean up old log files
            self._cleanup_old_logs()

            self.logger.info(f"Rotated audit log to {rotated_file}")

        except Exception as e:
            self.logger.error(f"Failed to rotate log: {e}")

    def _compress_log(self, log_file: Path):
        """Compress a log file using gzip"""
        try:
            with zipfile.ZipFile(f"{log_file}.zip", 'w', zipfile.ZIP_DEFLATED) as zipf:
                zipf.write(log_file, log_file.name)

            # Remove uncompressed file
            log_file.unlink()

        except Exception as e:
            self.logger.error(f"Failed to compress log {log_file}: {e}")

    def _cleanup_old_logs(self):
        """Remove old log files exceeding the maximum count"""
        # Get all compressed log files
        log_files = sorted(
            self.log_dir.glob("audit_*.log.zip"),
            key=lambda f: f.stat().st_mtime,
            reverse=True
        )

        # Remove files exceeding the limit
        for old_file in log_files[self.max_files:]:
            try:
                old_file.unlink()
                self.logger.info(f"Removed old audit log: {old_file}")
            except Exception as e:
                self.logger.error(f"Failed to remove old log {old_file}: {e}")

    def query_logs(
        self,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        operation: Optional[str] = None,
        session_id: Optional[str] = None,
        risk_level: Optional[str] = None,
        decision: Optional[str] = None,
        limit: int = 100,
        offset: int = 0
    ) -> List[Dict[str, Any]]:
        """
        Query audit logs with filters

        Args:
            start_time: Start of time range
            end_time: End of time range
            operation: Filter by operation type
            session_id: Filter by session ID
            risk_level: Filter by risk level
            decision: Filter by decision
            limit: Maximum number of results
            offset: Offset for pagination

        Returns:
            List of matching log entries
        """
        results = []

        # Read from current log file
        if self.current_log_file.exists():
            results.extend(self._read_log_file(self.current_log_file, start_time, end_time,
                                               operation, session_id, risk_level, decision))

        # Read from compressed log files
        for compressed_file in sorted(self.log_dir.glob("audit_*.log.zip"), reverse=True):
            results.extend(self._read_compressed_log(compressed_file, start_time, end_time,
                                                      operation, session_id, risk_level, decision))

        # Sort by timestamp (newest first)
        results.sort(key=lambda x: x['timestamp'], reverse=True)

        # Apply pagination
        return results[offset:offset + limit]

    def _read_log_file(
        self,
        log_file: Path,
        start_time: Optional[datetime],
        end_time: Optional[datetime],
        operation: Optional[str],
        session_id: Optional[str],
        risk_level: Optional[str],
        decision: Optional[str]
    ) -> List[Dict[str, Any]]:
        """Read and filter logs from a single log file"""
        results = []

        try:
            with open(log_file, 'r', encoding='utf-8') as f:
                for line in f:
                    try:
                        entry = json.loads(line.strip())

                        # Apply filters
                        if not self._matches_filters(entry, start_time, end_time,
                                                     operation, session_id, risk_level, decision):
                            continue

                        results.append(entry)

                    except json.JSONDecodeError as e:
                        self.logger.warning(f"Invalid JSON in log file: {e}")
                        continue

        except Exception as e:
            self.logger.error(f"Failed to read log file {log_file}: {e}")

        return results

    def _read_compressed_log(
        self,
        zip_file: Path,
        start_time: Optional[datetime],
        end_time: Optional[datetime],
        operation: Optional[str],
        session_id: Optional[str],
        risk_level: Optional[str],
        decision: Optional[str]
    ) -> List[Dict[str, Any]]:
        """Read and filter logs from a compressed log file"""
        results = []

        try:
            with zipfile.ZipFile(zip_file, 'r') as zipf:
                # Get the log file name (should be only one file in the zip)
                log_filename = zipf.namelist()[0]

                with zipf.open(log_filename) as f:
                    for line in f:
                        try:
                            entry = json.loads(line.decode('utf-8').strip())

                            # Apply filters
                            if not self._matches_filters(entry, start_time, end_time,
                                                         operation, session_id, risk_level, decision):
                                continue

                            results.append(entry)

                        except (json.JSONDecodeError, UnicodeDecodeError) as e:
                            self.logger.warning(f"Invalid entry in compressed log: {e}")
                            continue

        except Exception as e:
            self.logger.error(f"Failed to read compressed log {zip_file}: {e}")

        return results

    def _matches_filters(
        self,
        entry: Dict[str, Any],
        start_time: Optional[datetime],
        end_time: Optional[datetime],
        operation: Optional[str],
        session_id: Optional[str],
        risk_level: Optional[str],
        decision: Optional[str]
    ) -> bool:
        """Check if a log entry matches the specified filters"""
        # Parse entry timestamp
        try:
            entry_time = datetime.fromisoformat(entry['timestamp'].replace('Z', '+00:00'))
        except (KeyError, ValueError):
            return False

        # Apply time range filter
        if start_time and entry_time < start_time.replace(tzinfo=entry_time.tzinfo):
            return False
        if end_time and entry_time > end_time.replace(tzinfo=entry_time.tzinfo):
            return False

        # Apply other filters
        if operation and entry.get('operation') != operation:
            return False
        if session_id and entry.get('session_id') != session_id:
            return False
        if risk_level and entry.get('risk_level') != risk_level:
            return False
        if decision and entry.get('decision') != decision:
            return False

        return True

    def get_stats(self) -> Dict[str, Any]:
        """Get statistics about audit logs"""
        stats = {
            "total_operations": 0,
            "operations_by_type": {},
            "decisions_by_type": {},
            "risk_levels": {},
            "oldest_entry": None,
            "newest_entry": None,
            "log_files": 0,
            "total_size_bytes": 0
        }

        # Count from current log file
        if self.current_log_file.exists():
            stats["log_files"] += 1
            stats["total_size_bytes"] += self.current_log_file.stat().st_size

            with open(self.current_log_file, 'r', encoding='utf-8') as f:
                for line in f:
                    try:
                        entry = json.loads(line.strip())
                        self._update_stats(stats, entry)
                    except json.JSONDecodeError:
                        continue

        # Count from compressed files
        for compressed_file in self.log_dir.glob("audit_*.log.zip"):
            stats["log_files"] += 1
            stats["total_size_bytes"] += compressed_file.stat().st_size

            with zipfile.ZipFile(compressed_file, 'r') as zipf:
                log_filename = zipf.namelist()[0]
                with zipf.open(log_filename) as f:
                    for line in f:
                        try:
                            entry = json.loads(line.decode('utf-8').strip())
                            self._update_stats(stats, entry)
                        except (json.JSONDecodeError, UnicodeDecodeError):
                            continue

        return stats

    def _update_stats(self, stats: Dict[str, Any], entry: Dict[str, Any]):
        """Update statistics with a log entry"""
        stats["total_operations"] += 1

        # Count by operation type
        op = entry.get('operation', 'unknown')
        stats["operations_by_type"][op] = stats["operations_by_type"].get(op, 0) + 1

        # Count by decision
        decision = entry.get('decision', 'unknown')
        stats["decisions_by_type"][decision] = stats["decisions_by_type"].get(decision, 0) + 1

        # Count by risk level
        risk = entry.get('risk_level', 'unknown')
        stats["risk_levels"][risk] = stats["risk_levels"].get(risk, 0) + 1

        # Track oldest and newest entries
        timestamp = entry.get('timestamp')
        if timestamp:
            if stats["oldest_entry"] is None or timestamp < stats["oldest_entry"]:
                stats["oldest_entry"] = timestamp
            if stats["newest_entry"] is None or timestamp > stats["newest_entry"]:
                stats["newest_entry"] = timestamp

    def export_logs(
        self,
        format: str = "json",
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        operation: Optional[str] = None,
        session_id: Optional[str] = None
    ) -> str:
        """
        Export logs to JSON or CSV format

        Args:
            format: Export format (json or csv)
            start_time: Start of time range
            end_time: End of time range
            operation: Filter by operation type
            session_id: Filter by session ID

        Returns:
            Exported data as string
        """
        # Query logs (no pagination for export)
        logs = self.query_logs(
            start_time=start_time,
            end_time=end_time,
            operation=operation,
            session_id=session_id,
            limit=10000  # Reasonable limit for export
        )

        if format == "json":
            return json.dumps(logs, indent=2, ensure_ascii=False)

        elif format == "csv":
            import csv
            import io

            output = io.StringIO()
            if not logs:
                return ""

            # Get fieldnames from first entry
            fieldnames = list(logs[0].keys())

            writer = csv.DictWriter(output, fieldnames=fieldnames)
            writer.writeheader()

            for log in logs:
                # Flatten metadata for CSV
                flat_log = log.copy()
                if 'metadata' in flat_log and isinstance(flat_log['metadata'], dict):
                    metadata = flat_log.pop('metadata')
                    for key, value in metadata.items():
                        flat_log[f'metadata_{key}'] = value

                writer.writerow(flat_log)

            return output.getvalue()

        else:
            raise ValueError(f"Unsupported export format: {format}")

    def clear_logs(self, older_than_days: Optional[int] = None):
        """
        Clear audit logs

        Args:
            older_than_days: Only clear logs older than this many days (None = clear all)
        """
        with self.lock:
            if older_than_days is None:
                # Clear all logs
                for log_file in self.log_dir.glob("audit*.log*"):
                    try:
                        log_file.unlink()
                        self.logger.info(f"Cleared log file: {log_file}")
                    except Exception as e:
                        self.logger.error(f"Failed to clear {log_file}: {e}")

                self.recent_logs.clear()

            else:
                # Clear only old logs
                cutoff_date = datetime.utcnow() - timedelta(days=older_than_days)

                for compressed_file in self.log_dir.glob("audit_*.log.zip"):
                    try:
                        # Extract date from filename
                        filename = compressed_file.stem
                        date_str = filename.replace('audit_', '').replace('.log', '')
                        file_date = datetime.strptime(date_str, "%Y%m%d_%H%M%S")

                        if file_date < cutoff_date:
                            compressed_file.unlink()
                            self.logger.info(f"Cleared old log file: {compressed_file}")

                    except (ValueError, Exception) as e:
                        self.logger.error(f"Failed to process {compressed_file}: {e}")
