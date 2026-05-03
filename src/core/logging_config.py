"""
Logging Configuration - Centralized logging for the threat detection system
"""
import os
import logging
import logging.handlers
from datetime import datetime
from pathlib import Path
from typing import Optional


class ColoredFormatter(logging.Formatter):
    """Custom formatter with colors for different log levels"""

    COLORS = {
        'DEBUG': '\033[36m',    # Cyan
        'INFO': '\033[32m',     # Green
        'WARNING': '\033[33m',  # Yellow
        'ERROR': '\033[31m',   # Red
        'CRITICAL': '\033[35m',  # Magenta
    }
    RESET = '\033[0m'

    def format(self, record):
        log_color = self.COLORS.get(record.levelname, self.RESET)
        record.levelname = f"{log_color}{record.levelname}{self.RESET}"
        return super().format(record)


def setup_logging(
    log_level: str = "INFO",
    log_dir: str = "logs",
    log_to_file: bool = True,
    log_to_console: bool = True,
    max_bytes: int = 10 * 1024 * 1024,  # 10MB
    backup_count: int = 5
) -> logging.Logger:
    """
    Setup logging configuration for the threat detection system

    Args:
        log_level: Logging level (DEBUG, INFO, WARNING, ERROR, CRITICAL)
        log_dir: Directory to store log files
        log_to_file: Whether to log to file
        log_to_console: Whether to log to console
        max_bytes: Maximum size of log file before rotation
        backup_count: Number of backup files to keep

    Returns:
        Configured logger instance
    """
    # Create logs directory if it doesn't exist
    if log_to_file:
        Path(log_dir).mkdir(parents=True, exist_ok=True)

    # Get the root logger
    logger = logging.getLogger("threat_detection")
    logger.setLevel(getattr(logging, log_level.upper()))

    # Remove existing handlers
    logger.handlers.clear()

    # Create formatters
    file_formatter = logging.Formatter(
        '%(asctime)s - %(name)s - %(levelname)s - %(filename)s:%(lineno)d - %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )

    console_formatter = ColoredFormatter(
        '%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        datefmt='%H:%M:%S'
    )

    # File handler with rotation
    if log_to_file:
        log_file = os.path.join(log_dir, "threat_detection.log")
        file_handler = logging.handlers.RotatingFileHandler(
            log_file,
            maxBytes=max_bytes,
            backupCount=backup_count
        )
        file_handler.setLevel(getattr(logging, log_level.upper()))
        file_handler.setFormatter(file_formatter)
        logger.addHandler(file_handler)

        # Error log file
        error_file = os.path.join(log_dir, "errors.log")
        error_handler = logging.handlers.RotatingFileHandler(
            error_file,
            maxBytes=max_bytes,
            backupCount=backup_count
        )
        error_handler.setLevel(logging.ERROR)
        error_handler.setFormatter(file_formatter)
        logger.addHandler(error_handler)

    # Console handler
    if log_to_console:
        console_handler = logging.StreamHandler()
        console_handler.setLevel(getattr(logging, log_level.upper()))
        console_handler.setFormatter(console_formatter)
        logger.addHandler(console_handler)

    return logger


def get_logger(name: str) -> logging.Logger:
    """
    Get a logger instance for a specific module

    Args:
        name: Name of the module

    Returns:
        Logger instance
    """
    return logging.getLogger(f"threat_detection.{name}")


class AuditLogger:
    """Special logger for security audit logging"""

    def __init__(self, log_dir: str = "logs"):
        self.log_dir = log_dir
        Path(log_dir).mkdir(parents=True, exist_ok=True)

        self.audit_log = os.path.join(log_dir, "audit.log")
        self.logger = logging.getLogger("threat_detection.audit")

        # Setup file handler
        handler = logging.handlers.RotatingFileHandler(
            self.audit_log,
            maxBytes=10 * 1024 * 1024,
            backupCount=10
        )
        handler.setFormatter(logging.Formatter(
            '%(asctime)s - %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'
        ))
        self.logger.addHandler(handler)
        self.logger.setLevel(logging.INFO)

    def log_event(
        self,
        event_type: str,
        user: str,
        action: str,
        details: str = "",
        severity: str = "INFO"
    ):
        """Log an audit event"""
        message = f"type={event_type} user={user} action={action} details={details} severity={severity}"
        self.logger.log(getattr(logging, severity.upper()), message)

    def log_login(self, username: str, ip_address: str, success: bool):
        """Log a login attempt"""
        status = "SUCCESS" if success else "FAILED"
        self.log_event("LOGIN", username, status, f"ip={ip_address}")

    def log_alert(self, alert_id: str, severity: str, details: str):
        """Log an alert"""
        self.log_event("ALERT", "system", "GENERATED",
                       f"alert_id={alert_id} details={details}", severity)

    def log_auto_response(self, action: str, target: str, result: str):
        """Log an auto response action"""
        self.log_event("AUTO_RESPONSE", "system", action,
                       f"target={target} result={result}")

    def log_config_change(self, user: str, setting: str, old_value: str, new_value: str):
        """Log a configuration change"""
        self.log_event("CONFIG_CHANGE", user, "MODIFIED",
                       f"setting={setting} old={old_value} new={new_value}")


# Global logger instance
logger = setup_logging()
