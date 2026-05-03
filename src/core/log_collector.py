"""
Log Collector - Real-time log collection from various sources
"""
import os
import time
import threading
import queue
from datetime import datetime
from typing import Dict, List, Optional, Callable
from pathlib import Path
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler, FileModifiedEvent

from .log_parser import LogParserFactory, LogEntry
from .logging_config import get_logger

logger = get_logger("log_collector")


class LogFileHandler(FileSystemEventHandler):
    """Handler for log file changes"""

    def __init__(self, callback: Callable[[LogEntry], None], parser_factory: LogParserFactory):
        self.callback = callback
        self.parser_factory = parser_factory
        self.file_positions: Dict[str, int] = {}
        self._lock = threading.Lock()

    def on_modified(self, event: FileModifiedEvent):
        """Handle file modification event"""
        if event.is_directory:
            return

        file_path = event.src_path
        self._read_new_lines(file_path)

    def _read_new_lines(self, file_path: str):
        """Read new lines from the file"""
        try:
            with self._lock:
                # Get current file size
                current_size = os.path.getsize(file_path)
                last_position = self.file_positions.get(file_path, 0)

                # Handle file truncation (log rotation)
                if current_size < last_position:
                    last_position = 0

                # Read new content
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    f.seek(last_position)
                    new_lines = f.readlines()
                    new_position = f.tell()

                    # Update position
                    self.file_positions[file_path] = new_position

                # Parse new lines
                for line in new_lines:
                    line = line.strip()
                    if line:
                        entry = self.parser_factory.parse_line(line)
                        if entry:
                            entry.source = file_path
                            self.callback(entry)

        except Exception as e:
            logger.error(f"Error reading new lines from {file_path}: {e}")


class LogCollector:
    """Real-time log collector"""

    def __init__(self, config: Optional[Dict] = None):
        self.config = config or {}
        self.parser_factory = LogParserFactory()
        self.event_queue: queue.Queue = queue.Queue(maxsize=10000)
        self.observer: Optional[Observer] = None
        self.running = False
        self._handlers: Dict[str, LogFileHandler] = {}
        self._watch_threads: List[threading.Thread] = []

    def add_log_source(self, source_path: str, source_type: str = "file"):
        """Add a log source to monitor"""
        try:
            if source_type == "file":
                self._add_file_watch(source_path)
            elif source_type == "directory":
                self._add_directory_watch(source_path)
            else:
                logger.warning(f"Unknown source type: {source_type}")
        except Exception as e:
            logger.error(f"Error adding log source {source_path}: {e}")

    def _add_file_watch(self, file_path: str):
        """Add a single file to watch"""
        if not os.path.exists(file_path):
            logger.warning(f"Log file does not exist: {file_path}")
            # Create empty file for testing
            Path(file_path).parent.mkdir(parents=True, exist_ok=True)
            Path(file_path).touch()
            logger.info(f"Created placeholder log file: {file_path}")

        # Get directory and file name
        directory = os.path.dirname(file_path)
        file_name = os.path.basename(file_path)

        # Create handler
        handler = LogFileHandler(self._on_log_entry, self.parser_factory)

        # Initialize file position
        handler.file_positions[file_path] = os.path.getsize(
            file_path) if os.path.exists(file_path) else 0

        # Watch directory
        if not self.observer:
            self.observer = Observer()

        self.observer.schedule(handler, directory, recursive=False)
        self._handlers[file_path] = handler

        logger.info(f"Watching log file: {file_path}")

    def _add_directory_watch(self, dir_path: str):
        """Add a directory to watch for all log files"""
        if not os.path.exists(dir_path):
            logger.warning(f"Log directory does not exist: {dir_path}")
            Path(dir_path).mkdir(parents=True, exist_ok=True)

        if not self.observer:
            self.observer = Observer()

        handler = LogFileHandler(self._on_log_entry, self.parser_factory)
        self.observer.schedule(handler, dir_path, recursive=True)

        logger.info(f"Watching log directory: {dir_path}")

    def _on_log_entry(self, entry: LogEntry):
        """Callback for new log entries"""
        try:
            self.event_queue.put_nowait(entry)
        except queue.Full:
            logger.warning("Log event queue is full, dropping event")

    def start(self):
        """Start collecting logs"""
        if self.running:
            logger.warning("Log collector already running")
            return

        self.running = True

        # Start file observer
        if self.observer:
            self.observer.start()
            logger.info("Log file observer started")

        # Start background thread for batch processing
        self._batch_thread = threading.Thread(
            target=self._batch_processor, daemon=True)
        self._batch_thread.start()

        logger.info("Log collector started")

    def stop(self):
        """Stop collecting logs"""
        self.running = False

        if self.observer:
            self.observer.stop()
            self.observer.join(timeout=5)
            logger.info("Log file observer stopped")

        logger.info("Log collector stopped")

    def _batch_processor(self):
        """Background thread for batch processing"""
        batch = []
        batch_size = 100
        batch_timeout = 5  # seconds

        while self.running:
            try:
                # Collect events with timeout
                try:
                    entry = self.event_queue.get(timeout=batch_timeout)
                    batch.append(entry)
                except queue.Empty:
                    pass

                # Process batch if full or timeout
                if len(batch) >= batch_size or (batch and self.event_queue.empty()):
                    self._process_batch(batch)
                    batch = []

            except Exception as e:
                logger.error(f"Error in batch processor: {e}")
                time.sleep(1)

    def _process_batch(self, batch: List[LogEntry]):
        """Process a batch of log entries"""
        if not batch:
            return

        # Group by source type
        by_type: Dict[str, List[LogEntry]] = {}
        for entry in batch:
            if entry.source_type not in by_type:
                by_type[entry.source_type] = []
            by_type[entry.source_type].append(entry)

        # Log summary
        for source_type, entries in by_type.items():
            warning_count = sum(1 for e in entries if e.level == 'WARNING')
            error_count = sum(1 for e in entries if e.level == 'ERROR')

            if warning_count > 0 or error_count > 0:
                logger.debug(
                    f"Batch from {source_type}: {len(entries)} entries, {warning_count} warnings, {error_count} errors")

    def get_event(self, timeout: float = 1.0) -> Optional[LogEntry]:
        """Get a log event from the queue"""
        try:
            return self.event_queue.get(timeout=timeout)
        except queue.Empty:
            return None

    def get_queue_size(self) -> int:
        """Get current queue size"""
        return self.event_queue.qsize()

    def get_stats(self) -> Dict:
        """Get collector statistics"""
        return {
            'running': self.running,
            'queue_size': self.event_queue.qsize(),
            'watched_files': len(self._handlers),
            'files': list(self._handlers.keys())
        }


class LinuxLogCollector(LogCollector):
    """Specialized collector for Linux system logs"""

    DEFAULT_PATHS = [
        '/var/log/auth.log',
        '/var/log/secure',
        '/var/log/syslog',
        '/var/log/messages',
        '/var/log/kern.log',
    ]

    def __init__(self, config: Optional[Dict] = None):
        super().__init__(config)
        self.linux_paths = config.get('linux_paths', []) if config else []

    def start_linux_collection(self):
        """Start collecting from Linux log paths"""
        # Use default paths if none specified
        paths = self.linux_paths if self.linux_paths else self.DEFAULT_PATHS

        for path in paths:
            if os.path.exists(path):
                self.add_log_source(path, "file")
            else:
                logger.debug(f"Linux log path not accessible: {path}")

        self.start()


class WindowsLogCollector(LogCollector):
    """Specialized collector for Windows Event Logs"""

    def __init__(self, config: Optional[Dict] = None):
        super().__init__(config)
        self.event_logs = config.get(
            'event_logs', ['Security', 'System', 'Application']) if config else []

    def start_windows_collection(self):
        """Start collecting from Windows Event Logs"""
        # Note: Windows Event Log collection requires win32evtlog
        # This is a placeholder for the actual implementation
        logger.info("Windows Event Log collection initialized")
        logger.info(f"Monitoring: {', '.join(self.event_logs)}")

        # For demonstration, create a sample log file
        sample_log = "logs/windows_event_log.txt"
        Path("logs").mkdir(exist_ok=True)

        if not os.path.exists(sample_log):
            with open(sample_log, 'w') as f:
                f.write("# Windows Event Log Sample\n")
                f.write("2026-04-29 10:00:00 EventID=4624: Successful login\n")
                f.write("2026-04-29 10:05:00 EventID=4625: Failed login attempt\n")

        self.add_log_source(sample_log, "file")
        self.start()


class NetworkLogCollector(LogCollector):
    """Specialized collector for network logs"""

    DEFAULT_PATHS = [
        '/var/log/iptables.log',
        '/var/log/firewall.log',
        '/var/log/nftables.log',
    ]

    def __init__(self, config: Optional[Dict] = None):
        super().__init__(config)
        self.network_paths = config.get('network_paths', []) if config else []

    def start_network_collection(self):
        """Start collecting from network log paths"""
        paths = self.network_paths if self.network_paths else self.DEFAULT_PATHS

        for path in paths:
            if os.path.exists(path):
                self.add_log_source(path, "file")
            else:
                logger.debug(f"Network log path not accessible: {path}")

        self.start()
