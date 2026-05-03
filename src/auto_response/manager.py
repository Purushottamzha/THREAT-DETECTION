"""
Auto-Response System - Automated threat response capabilities
"""
import re
import subprocess
import ipaddress
from datetime import datetime
from typing import Dict, List, Optional, Any
from dataclasses import dataclass
import threading
import time
from src.core.logging_config import get_logger
from src.core.database import db
import os
import sys

# Add project root to path for imports
project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, project_root)


logger = get_logger("auto_response")


@dataclass
class ResponseAction:
    """Auto-response action"""
    action_type: str  # block_ip, kill_process, lock_account, quarantine_file
    target: str
    reason: str
    success: bool = False
    timestamp: datetime = None
    details: str = ""

    def __post_init__(self):
        if self.timestamp is None:
            self.timestamp = datetime.now()


class IPBlocker:
    """IP blocking functionality"""

    def __init__(self, config: Dict):
        self.config = config
        self.enabled = config.get('enabled', False)
        self.duration_minutes = config.get('duration_minutes', 60)
        self.whitelist = config.get('whitelist', [])
        self.blocked_ips: Dict[str, datetime] = {}

    def is_whitelisted(self, ip: str) -> bool:
        """Check if IP is whitelisted"""
        try:
            ip_obj = ipaddress.ip_address(ip)

            for cidr in self.whitelist:
                network = ipaddress.ip_network(cidr, strict=False)
                if ip_obj in network:
                    return True

            return False
        except:
            return False

    def block_ip(self, ip: str, reason: str = "") -> bool:
        """Block an IP address"""
        if not self.enabled:
            return False

        if self.is_whitelisted(ip):
            logger.warning(f"Blocked attempt on whitelisted IP: {ip}")
            return False

        try:
            # Try iptables (Linux)
            if os.name == 'posix':
                # Check if already blocked
                if ip in self.blocked_ips:
                    logger.info(f"IP already blocked: {ip}")
                    return True

                # Add iptables rule
                result = subprocess.run(
                    ['iptables', '-A', 'INPUT', '-s', ip, '-j', 'DROP'],
                    capture_output=True,
                    text=True
                )

                if result.returncode == 0:
                    self.blocked_ips[ip] = datetime.now()
                    logger.info(f"Blocked IP: {ip}")
                    return True
                else:
                    logger.error(f"Failed to block IP {ip}: {result.stderr}")
                    return False

            # Windows (placeholder - would use Windows Firewall API)
            elif os.name == 'nt':
                logger.info(f"Windows IP block not implemented: {ip}")
                return True

        except Exception as e:
            logger.error(f"Error blocking IP {ip}: {e}")
            return False

    def unblock_ip(self, ip: str) -> bool:
        """Unblock an IP address"""
        try:
            if os.name == 'posix':
                result = subprocess.run(
                    ['iptables', '-D', 'INPUT', '-s', ip, '-j', 'DROP'],
                    capture_output=True,
                    text=True
                )

                if ip in self.blocked_ips:
                    del self.blocked_ips[ip]

                logger.info(f"Unblocked IP: {ip}")
                return result.returncode == 0

        except Exception as e:
            logger.error(f"Error unblocking IP {ip}: {e}")
            return False

    def cleanup_expired(self) -> int:
        """Remove expired blocks"""
        cleaned = 0
        now = datetime.now()

        expired = []
        for ip, blocked_time in self.blocked_ips.items():
            duration = (now - blocked_time).total_seconds() / 60
            if duration > self.duration_minutes:
                expired.append(ip)

        for ip in expired:
            if self.unblock_ip(ip):
                cleaned += 1

        return cleaned


class ProcessKiller:
    """Process termination functionality"""

    def __init__(self, config: Dict):
        self.config = config
        self.enabled = config.get('enabled', False)
        self.suspicious_processes = config.get('suspicious_processes', [])
        self.require_confirmation = config.get('require_confirmation', False)

    def kill_process(self, process_name: str, pid: Optional[int] = None) -> bool:
        """Kill a suspicious process"""
        if not self.enabled:
            return False

        try:
            if pid:
                # Kill by PID
                if os.name == 'posix':
                    result = subprocess.run(
                        ['kill', '-9', str(pid)],
                        capture_output=True,
                        text=True
                    )
                else:
                    result = subprocess.run(
                        ['taskkill', '/F', '/PID', str(pid)],
                        capture_output=True,
                        text=True
                    )

                logger.info(f"Killed process {process_name} (PID: {pid})")
                return result.returncode == 0

            elif process_name:
                # Kill by name
                if os.name == 'posix':
                    result = subprocess.run(
                        ['pkill', '-f', process_name],
                        capture_output=True,
                        text=True
                    )
                else:
                    result = subprocess.run(
                        ['taskkill', '/F', '/IM', process_name],
                        capture_output=True,
                        text=True
                    )

                logger.info(f"Killed processes matching: {process_name}")
                return result.returncode == 0

            return False

        except Exception as e:
            logger.error(f"Error killing process {process_name}: {e}")
            return False

    def check_suspicious(self, process_name: str) -> bool:
        """Check if process is in suspicious list"""
        process_lower = process_name.lower()
        for suspicious in self.suspicious_processes:
            if suspicious.lower() in process_lower:
                return True
        return False


class AccountLocker:
    """Account locking functionality"""

    def __init__(self, config: Dict):
        self.config = config
        self.enabled = config.get('enabled', False)
        self.failed_login_threshold = config.get('failed_login_threshold', 10)
        self.lockout_duration_minutes = config.get(
            'lockout_duration_minutes', 30)
        self.failed_logins: Dict[str, List[datetime]] = {}

    def record_failed_login(self, username: str) -> bool:
        """Record a failed login attempt"""
        if not self.enabled:
            return False

        now = datetime.now()

        if username not in self.failed_logins:
            self.failed_logins[username] = []

        # Clean old attempts
        self.failed_logins[username] = [
            t for t in self.failed_logins[username]
            if (now - t).total_seconds() < 3600  # Keep last hour
        ]

        self.failed_logins[username].append(now)

        # Check threshold
        if len(self.failed_logins[username]) >= self.failed_login_threshold:
            return self.lock_account(username)

        return False

    def lock_account(self, username: str) -> bool:
        """Lock a user account"""
        if not self.enabled:
            return False

        try:
            if os.name == 'posix':
                # Lock account using passwd
                result = subprocess.run(
                    ['passwd', '-l', username],
                    capture_output=True,
                    text=True
                )

                logger.warning(f"Locked account: {username}")
                return result.returncode == 0

            # Windows (placeholder)
            elif os.name == 'nt':
                logger.warning(
                    f"Windows account lock not implemented: {username}")
                return True

            return False

        except Exception as e:
            logger.error(f"Error locking account {username}: {e}")
            return False

    def unlock_account(self, username: str) -> bool:
        """Unlock a user account"""
        try:
            if os.name == 'posix':
                result = subprocess.run(
                    ['passwd', '-u', username],
                    capture_output=True,
                    text=True
                )

                logger.info(f"Unlocked account: {username}")
                if username in self.failed_logins:
                    del self.failed_logins[username]

                return result.returncode == 0

            return False

        except Exception as e:
            logger.error(f"Error unlocking account {username}: {e}")
            return False


class FileQuarantiner:
    """File quarantine functionality"""

    def __init__(self, config: Dict):
        self.config = config
        self.enabled = config.get('enabled', False)
        self.suspicious_extensions = config.get('suspicious_extensions', [])
        self.quarantine_directory = config.get(
            'quarantine_directory', 'quarantine/')
        self._ensure_quarantine_dir()

    def _ensure_quarantine_dir(self):
        """Ensure quarantine directory exists"""
        os.makedirs(self.quarantine_directory, exist_ok=True)

    def quarantine_file(self, file_path: str, reason: str = "") -> bool:
        """Quarantine a suspicious file"""
        if not self.enabled:
            return False

        if not os.path.exists(file_path):
            logger.warning(f"File not found for quarantine: {file_path}")
            return False

        try:
            # Generate quarantine name
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            filename = os.path.basename(file_path)
            quarantine_name = f"{timestamp}_{filename}"
            quarantine_path = os.path.join(
                self.quarantine_directory, quarantine_name)

            # Move file to quarantine
            os.rename(file_path, quarantine_path)

            logger.warning(
                f"Quarantined file: {file_path} -> {quarantine_path}")
            return True

        except Exception as e:
            logger.error(f"Error quarantining file {file_path}: {e}")
            return False

    def is_suspicious(self, file_path: str) -> bool:
        """Check if file has suspicious extension"""
        ext = os.path.splitext(file_path)[1].lower()
        return ext in self.suspicious_extensions

    def restore_file(self, quarantine_name: str, original_path: str) -> bool:
        """Restore a quarantined file"""
        try:
            quarantine_path = os.path.join(
                self.quarantine_directory, quarantine_name)

            if not os.path.exists(quarantine_path):
                logger.warning(
                    f"Quarantined file not found: {quarantine_name}")
                return False

            os.rename(quarantine_path, original_path)
            logger.info(f"Restored file: {quarantine_name} -> {original_path}")
            return True

        except Exception as e:
            logger.error(f"Error restoring file {quarantine_name}: {e}")
            return False


class AutoResponseManager:
    """Main auto-response manager"""

    def __init__(self, config: Dict):
        self.config = config
        self.enabled = config.get('enabled', False)

        # Initialize response handlers
        ar_config = config.get('auto_response', {})

        self.ip_blocker = IPBlocker(ar_config.get('block_ip', {}))
        self.process_killer = ProcessKiller(ar_config.get('kill_process', {}))
        self.account_locker = AccountLocker(ar_config.get('lock_account', {}))
        self.file_quarantiner = FileQuarantiner(
            ar_config.get('quarantine_file', {}))

        self.response_log: List[ResponseAction] = []
        self._cleanup_thread: Optional[threading.Thread] = None

        logger.info("Auto-response manager initialized")

    def start(self):
        """Start auto-response manager"""
        if not self.enabled:
            logger.info("Auto-response is disabled")
            return

        # Start cleanup thread
        self._cleanup_thread = threading.Thread(
            target=self._cleanup_loop, daemon=True)
        self._cleanup_thread.start()

        logger.info("Auto-response manager started")

    def stop(self):
        """Stop auto-response manager"""
        logger.info("Auto-response manager stopped")

    def _cleanup_loop(self):
        """Background cleanup loop"""
        while self.enabled:
            try:
                # Clean up expired IP blocks
                self.ip_blocker.cleanup_expired()
            except Exception as e:
                logger.error(f"Error in cleanup loop: {e}")

            time.sleep(60)  # Run every minute

    def handle_anomaly(
        self,
        anomaly_score: float,
        source: str,
        source_type: str,
        metadata: Dict
    ) -> List[ResponseAction]:
        """Handle an anomaly and take appropriate action"""
        if not self.enabled:
            return []

        actions = []
        threshold = self.config.get('alerts', {}).get(
            'severity', {}).get('critical', {}).get('threshold', 0.9)

        # Only take action for high-confidence anomalies
        if anomaly_score < threshold:
            return actions

        # IP blocking
        if self.ip_blocker.enabled and source_type == 'linux':
            ip = metadata.get('ip', '')
            if ip and not self.ip_blocker.is_whitelisted(ip):
                success = self.ip_blocker.block_ip(
                    ip, f"Anomaly score: {anomaly_score}")
                action = ResponseAction(
                    action_type='block_ip',
                    target=ip,
                    reason=f"Anomaly detected (score: {anomaly_score})",
                    success=success
                )
                actions.append(action)
                self._log_action(action)

        # Process killing
        if self.process_killer.enabled:
            process = metadata.get('process', '')
            if process and self.process_killer.check_suspicious(process):
                success = self.process_killer.kill_process(process)
                action = ResponseAction(
                    action_type='kill_process',
                    target=process,
                    reason=f"Suspicious process detected",
                    success=success
                )
                actions.append(action)
                self._log_action(action)

        # Account locking
        if self.account_locker.enabled:
            username = metadata.get('user', '')
            if username and 'failed' in metadata.get('message', '').lower():
                locked = self.account_locker.record_failed_login(username)
                if locked:
                    action = ResponseAction(
                        action_type='lock_account',
                        target=username,
                        reason="Failed login threshold exceeded",
                        success=True
                    )
                    actions.append(action)
                    self._log_action(action)

        # File quarantine
        if self.file_quarantiner.enabled:
            file_path = metadata.get('file_path', '')
            if file_path and self.file_quarantiner.is_suspicious(file_path):
                success = self.file_quarantiner.quarantine_file(file_path)
                action = ResponseAction(
                    action_type='quarantine_file',
                    target=file_path,
                    reason="Suspicious file detected",
                    success=success
                )
                actions.append(action)
                self._log_action(action)

        return actions

    def _log_action(self, action: ResponseAction):
        """Log auto-response action to database"""
        self.response_log.append(action)

        # Also log to database
        try:
            with db._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    INSERT INTO auto_response_log (
                        timestamp, action_type, target, result, success
                    ) VALUES (?, ?, ?, ?, ?)
                ''', (
                    action.timestamp.isoformat(),
                    action.action_type,
                    action.target,
                    action.reason,
                    1 if action.success else 0
                ))
        except Exception as e:
            logger.error(f"Failed to log action to database: {e}")

    def get_response_history(self, limit: int = 50) -> List[ResponseAction]:
        """Get auto-response action history"""
        return self.response_log[-limit:]

    def get_stats(self) -> Dict[str, Any]:
        """Get auto-response statistics"""
        return {
            'enabled': self.enabled,
            'ip_blocker': {
                'enabled': self.ip_blocker.enabled,
                'blocked_count': len(self.ip_blocker.blocked_ips)
            },
            'process_killer': {
                'enabled': self.process_killer.enabled
            },
            'account_locker': {
                'enabled': self.account_locker.enabled
            },
            'file_quarantiner': {
                'enabled': self.file_quarantiner.enabled
            },
            'total_actions': len(self.response_log)
        }


# Global auto-response manager instance
auto_response_manager = None


def get_auto_response_manager(config: Optional[Dict] = None) -> AutoResponseManager:
    """Get or create auto-response manager instance"""
    global auto_response_manager
    if auto_response_manager is None:
        auto_response_manager = AutoResponseManager(config or {})
    return auto_response_manager
