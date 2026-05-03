"""
Log Parser - Parse various log formats from different sources
"""
import re
import json
from datetime import datetime
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass, field
from abc import ABC, abstractmethod
from src.core.logging_config import get_logger
import os
import sys

# Add project root to path for imports
project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, project_root)


logger = get_logger("log_parser")


@dataclass
class LogEntry:
    """Represents a parsed log entry"""
    timestamp: datetime
    source: str
    source_type: str  # linux, windows, network, custom
    level: str
    message: str
    raw_line: str
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary"""
        return {
            'timestamp': self.timestamp.isoformat(),
            'source': self.source,
            'source_type': self.source_type,
            'level': self.level,
            'message': self.message,
            'raw_line': self.raw_line,
            'metadata': self.metadata
        }


class LogParser(ABC):
    """Abstract base class for log parsers"""

    @abstractmethod
    def parse(self, line: str) -> Optional[LogEntry]:
        """Parse a single log line"""
        pass

    @abstractmethod
    def can_parse(self, line: str) -> bool:
        """Check if this parser can handle the line"""
        pass


class LinuxAuthParser(LogParser):
    """Parser for Linux auth.log / secure logs"""

    # SSH login pattern
    SSH_PATTERN = re.compile(
        r'(?P<timestamp>\w+\s+\d+\s+\d+:\d+:\d+)\s+'
        r'(?P<host>\S+)\s+sshd\[(?P<pid>\d+)\]:\s+'
        r'(?P<message>.*)'
    )

    # sudo command pattern
    SUDO_PATTERN = re.compile(
        r'(?P<timestamp>\w+\s+\d+\s+\d+:\d+:\d+)\s+'
        r'(?P<host>\S+)\s+sudo\[(?P<pid>\d+)\]:\s+'
        r'(?P<message>.*)'
    )

    # PAM authentication pattern
    PAM_PATTERN = re.compile(
        r'(?P<timestamp>\w+\s+\d+\s+\d+:\d+:\d+)\s+'
        r'(?P<host>\S+)\s+(?P<process>\S+)\[(?P<pid>\d+)\]:\s+'
        r'PAM\s+(?P<pam_message>.*)'
    )

    # Failed login pattern
    FAILED_LOGIN_PATTERN = re.compile(
        r'Failed password for(?:\s+(?P<invalid>\S+))?\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)'
    )

    # Successful login pattern
    SUCCESS_LOGIN_PATTERN = re.compile(
        r'Accepted (?:password|publickey) for(?:\s+(?P<user>\S+))?\s+from\s+(?P<ip>\S+)'
    )

    def can_parse(self, line: str) -> bool:
        """Check if line is a Linux auth log"""
        return 'sshd' in line or 'sudo' in line or 'PAM' in line or 'login' in line.lower()

    def parse(self, line: str) -> Optional[LogEntry]:
        """Parse a Linux auth log line"""
        try:
            # Try SSH pattern
            match = self.SSH_PATTERN.match(line)
            if match:
                return self._parse_ssh(match.groupdict(), line)

            # Try sudo pattern
            match = self.SUDO_PATTERN.match(line)
            if match:
                return self._parse_sudo(match.groupdict(), line)

            # Try PAM pattern
            match = self.PAM_PATTERN.match(line)
            if match:
                return self._parse_pam(match.groupdict(), line)

            return None
        except Exception as e:
            logger.debug(f"Failed to parse Linux auth log: {e}")
            return None

    def _parse_ssh(self, groups: Dict, line: str) -> LogEntry:
        """Parse SSH log entry"""
        message = groups.get('message', '')

        # Determine log level
        level = 'INFO'
        if 'Failed' in message:
            level = 'WARNING'
        elif 'Accepted' in message:
            level = 'INFO'
        elif 'Invalid' in message or 'error' in message.lower():
            level = 'ERROR'

        # Extract metadata
        metadata = {
            'host': groups.get('host', ''),
            'pid': groups.get('pid', ''),
        }

        # Check for specific events
        failed_match = self.FAILED_LOGIN_PATTERN.search(message)
        if failed_match:
            metadata.update(failed_match.groupdict())
            level = 'WARNING'

        success_match = self.SUCCESS_LOGIN_PATTERN.search(message)
        if success_match:
            metadata.update(success_match.groupdict())

        return LogEntry(
            timestamp=self._parse_timestamp(groups.get('timestamp', '')),
            source=groups.get('host', 'localhost'),
            source_type='linux',
            level=level,
            message=message,
            raw_line=line,
            metadata=metadata
        )

    def _parse_sudo(self, groups: Dict, line: str) -> LogEntry:
        """Parse sudo log entry"""
        message = groups.get('message', '')

        level = 'INFO'
        if 'incorrect password' in message.lower() or 'authentication failure' in message.lower():
            level = 'WARNING'

        return LogEntry(
            timestamp=self._parse_timestamp(groups.get('timestamp', '')),
            source=groups.get('host', 'localhost'),
            source_type='linux',
            level=level,
            message=message,
            raw_line=line,
            metadata={
                'host': groups.get('host', ''),
                'pid': groups.get('pid', ''),
            }
        )

    def _parse_pam(self, groups: Dict, line: str) -> LogEntry:
        """Parse PAM log entry"""
        message = groups.get('pam_message', '')

        level = 'INFO'
        if 'authentication failure' in message.lower():
            level = 'WARNING'

        return LogEntry(
            timestamp=self._parse_timestamp(groups.get('timestamp', '')),
            source=groups.get('host', 'localhost'),
            source_type='linux',
            level=level,
            message=message,
            raw_line=line,
            metadata={
                'process': groups.get('process', ''),
                'pid': groups.get('pid', ''),
            }
        )

    def _parse_timestamp(self, ts: str) -> datetime:
        """Parse timestamp - add current year"""
        try:
            # Format: "Mon Jan 15 12:30:45"
            current_year = datetime.now().year
            ts_with_year = f"{current_year} {ts}"
            return datetime.strptime(ts_with_year, "%Y %b %d %H:%M:%S")
        except:
            return datetime.now()


class WindowsEventParser(LogParser):
    """Parser for Windows Event Log entries"""

    # Event ID patterns for security events
    SECURITY_EVENTS = {
        4624: ('Successful Login', 'INFO'),
        4625: ('Failed Login', 'WARNING'),
        4634: ('Logoff', 'INFO'),
        4648: ('Explicit Credential Login', 'INFO'),
        4672: ('Special Privileges Assigned', 'WARNING'),
        4720: ('User Account Created', 'WARNING'),
        4722: ('User Account Enabled', 'INFO'),
        4723: ('Password Change Attempt', 'INFO'),
        4724: ('Password Reset Attempt', 'INFO'),
        4725: ('User Account Disabled', 'WARNING'),
        4726: ('User Account Deleted', 'WARNING'),
    }

    def can_parse(self, line: str) -> bool:
        """Check if line is a Windows event log"""
        return 'EventID' in line or 'EventLog' in line

    def parse(self, line: str) -> Optional[LogEntry]:
        """Parse a Windows event log line"""
        try:
            # Try to extract JSON or structured data
            if line.strip().startswith('{'):
                data = json.loads(line)
                return self._parse_json_event(data, line)

            # Try regex patterns
            return self._parse_text_event(line)
        except Exception as e:
            logger.debug(f"Failed to parse Windows event log: {e}")
            return None

    def _parse_json_event(self, data: Dict, line: str) -> Optional[LogEntry]:
        """Parse JSON formatted Windows event"""
        try:
            event_id = data.get('EventID', 0)
            event_type = data.get('EventType', 'Unknown')
            timestamp = data.get('TimeCreated', '')

            # Get event description
            event_desc, level = self.SECURITY_EVENTS.get(
                event_id, ('Unknown Event', 'INFO'))

            return LogEntry(
                timestamp=datetime.fromisoformat(timestamp.replace(
                    'Z', '+00:00')) if timestamp else datetime.now(),
                source=data.get('Computer', 'localhost'),
                source_type='windows',
                level=level,
                message=f"EventID {event_id}: {event_desc}",
                raw_line=line,
                metadata=data
            )
        except Exception as e:
            logger.debug(f"Failed to parse JSON event: {e}")
            return None

    def _parse_text_event(self, line: str) -> Optional[LogEntry]:
        """Parse text formatted Windows event"""
        # Simple text parsing
        if 'EventID' in line:
            match = re.search(r'EventID[=:](\d+)', line)
            if match:
                event_id = int(match.group(1))
                event_desc, level = self.SECURITY_EVENTS.get(
                    event_id, ('Unknown', 'INFO'))

                return LogEntry(
                    timestamp=datetime.now(),
                    source='windows',
                    source_type='windows',
                    level=level,
                    message=f"EventID {event_id}: {event_desc}",
                    raw_line=line,
                    metadata={'event_id': event_id}
                )

        return None


class NetworkLogParser(LogParser):
    """Parser for network logs (firewall, IDS, etc.)"""

    # Common firewall log pattern
    FIREWALL_PATTERN = re.compile(
        r'(?P<timestamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+'
        r'(?P<action>\S+)\s+'
        r'(?P<protocol>\S+)\s+'
        r'(?P<src_ip>\S+):(?P<src_port>\d+)\s+'
        r'(?P<dst_ip>\S+):(?P<dst_port>\d+)'
    )

    # Apache/Nginx access log pattern
    ACCESS_LOG_PATTERN = re.compile(
        r'(?P<ip>\S+)\s+-\s+-\s+'
        r'\[(?P<timestamp>[^\]]+)\]\s+'
        r'"(?P<method>\S+)\s+(?P<path>\S+)\s+(?P<protocol>\S+)"\s+'
        r'(?P<status>\d+)\s+'
        r'(?P<size>\d+)'
    )

    def can_parse(self, line: str) -> bool:
        """Check if line is a network log"""
        return any(pattern in line for pattern in ['ACCEPT', 'DROP', 'REJECT', 'BLOCK', 'iptables'])

    def parse(self, line: str) -> Optional[LogEntry]:
        """Parse a network log line"""
        try:
            # Try firewall pattern
            match = self.FIREWALL_PATTERN.match(line)
            if match:
                return self._parse_firewall(match.groupdict(), line)

            # Try access log pattern
            match = self.ACCESS_LOG_PATTERN.match(line)
            if match:
                return self._parse_access_log(match.groupdict(), line)

            return None
        except Exception as e:
            logger.debug(f"Failed to parse network log: {e}")
            return None

    def _parse_firewall(self, groups: Dict, line: str) -> LogEntry:
        """Parse firewall log entry"""
        action = groups.get('action', '').upper()

        level = 'INFO'
        if action in ['DROP', 'REJECT', 'BLOCK']:
            level = 'WARNING'

        return LogEntry(
            timestamp=datetime.strptime(groups.get(
                'timestamp', ''), "%Y-%m-%d %H:%M:%S"),
            source='firewall',
            source_type='network',
            level=level,
            message=f"{action} {groups.get('protocol', '')} from {groups.get('src_ip', '')}:{groups.get('src_port', '')} to {groups.get('dst_ip', '')}:{groups.get('dst_port', '')}",
            raw_line=line,
            metadata=groups
        )

    def _parse_access_log(self, groups: Dict, line: str) -> LogEntry:
        """Parse access log entry"""
        status = int(groups.get('status', 0))

        level = 'INFO'
        if status >= 500:
            level = 'ERROR'
        elif status >= 400:
            level = 'WARNING'

        return LogEntry(
            timestamp=datetime.strptime(groups.get(
                'timestamp', ''), "%d/%b/%Y:%H:%M:%S %z"),
            source='webserver',
            source_type='network',
            level=level,
            message=f"{groups.get('method', '')} {groups.get('path', '')} - {status}",
            raw_line=line,
            metadata={
                'ip': groups.get('ip', ''),
                'method': groups.get('method', ''),
                'path': groups.get('path', ''),
                'status': status,
                'size': groups.get('size', '')
            }
        )


class GenericLogParser(LogParser):
    """Generic log parser for unknown formats"""

    # Common log level patterns
    LEVEL_PATTERN = re.compile(
        r'\b(DEBUG|INFO|WARNING|WARN|ERROR|CRITICAL|FATAL|TRACE)\b', re.IGNORECASE)

    # Timestamp patterns
    TIMESTAMP_PATTERNS = [
        re.compile(r'\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}'),
        re.compile(r'\d{2}/\w+/\d{4}:\d{2}:\d{2}:\d{2}'),
        re.compile(r'\w+\s+\d+\s+\d{2}:\d{2}:\d{2}'),
    ]

    def can_parse(self, line: str) -> bool:
        """Can parse any line"""
        return True

    def parse(self, line: str) -> Optional[LogEntry]:
        """Parse a generic log line"""
        try:
            # Extract log level
            level = 'INFO'
            level_match = self.LEVEL_PATTERN.search(line)
            if level_match:
                level = level_match.group(1).upper()
                if level == 'WARN':
                    level = 'WARNING'
                elif level == 'FATAL':
                    level = 'CRITICAL'

            # Extract timestamp
            timestamp = datetime.now()
            for pattern in self.TIMESTAMP_PATTERNS:
                match = pattern.search(line)
                if match:
                    try:
                        ts_str = match.group(0)
                        if '-' in ts_str and ':' in ts_str:
                            if ts_str.count('-') == 2:
                                timestamp = datetime.strptime(
                                    ts_str, "%Y-%m-%d %H:%M:%S")
                    except:
                        pass

            return LogEntry(
                timestamp=timestamp,
                source='generic',
                source_type='custom',
                level=level,
                message=line.strip(),
                raw_line=line,
                metadata={}
            )
        except Exception as e:
            logger.debug(f"Failed to parse generic log: {e}")
            return None


class LogParserFactory:
    """Factory for creating log parsers"""

    def __init__(self):
        self.parsers: List[LogParser] = [
            LinuxAuthParser(),
            WindowsEventParser(),
            NetworkLogParser(),
            GenericLogParser(),  # Fallback parser
        ]

    def parse_line(self, line: str) -> Optional[LogEntry]:
        """Parse a log line using appropriate parser"""
        line = line.strip()
        if not line:
            return None

        for parser in self.parsers[:-1]:  # Skip generic parser
            if parser.can_parse(line):
                result = parser.parse(line)
                if result:
                    return result

        # Fallback to generic parser
        return self.parsers[-1].parse(line)

    def parse_file(self, file_path: str) -> List[LogEntry]:
        """Parse all lines in a log file"""
        entries = []

        if not os.path.exists(file_path):
            logger.warning(f"Log file not found: {file_path}")
            return entries

        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                entry = self.parse_line(line)
                if entry:
                    entries.append(entry)

        logger.info(f"Parsed {len(entries)} entries from {file_path}")
        return entries
