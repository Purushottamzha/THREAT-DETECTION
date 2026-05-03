"""
Database Models - SQLite database for storing events and alerts
"""
import sqlite3
import json
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, asdict
from contextlib import contextmanager
from src.core.logging_config import get_logger
import os
import sys

# Add project root to path for imports
project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, project_root)


logger = get_logger("database")


@dataclass
class Event:
    """Security event record"""
    id: Optional[int] = None
    timestamp: datetime = None
    source: str = ""
    source_type: str = ""
    level: str = ""
    message: str = ""
    raw_line: str = ""
    metadata_json: str = ""
    anomaly_score: float = 0.0
    is_anomaly: bool = False
    processed: bool = False

    def __post_init__(self):
        if self.timestamp is None:
            self.timestamp = datetime.now()
        if isinstance(self.metadata_json, dict):
            self.metadata_json = json.dumps(self.metadata_json)


@dataclass
class Alert:
    """Alert record"""
    id: Optional[int] = None
    timestamp: datetime = None
    severity: str = ""  # critical, high, medium, low, info
    title: str = ""
    description: str = ""
    source: str = ""
    source_type: str = ""
    anomaly_score: float = 0.0
    recommended_action: str = ""
    status: str = "new"  # new, acknowledged, resolved, false_positive
    acknowledged_by: str = ""
    acknowledged_at: datetime = None
    resolved_at: datetime = None

    def __post_init__(self):
        if self.timestamp is None:
            self.timestamp = datetime.now()


@dataclass
class ThreatIndicator:
    """Threat intelligence indicator"""
    id: Optional[int] = None
    indicator_type: str = ""  # ip, domain, hash, url
    value: str = ""
    source: str = ""
    confidence: float = 0.0
    description: str = ""
    first_seen: datetime = None
    last_seen: datetime = None
    tags: str = ""  # comma-separated

    def __post_init__(self):
        if self.first_seen is None:
            self.first_seen = datetime.now()
        if self.last_seen is None:
            self.last_seen = datetime.now()


class Database:
    """SQLite database manager"""

    def __init__(self, db_path: str = "data/threat_detection.db"):
        self.db_path = db_path
        self._ensure_db_directory()
        self._init_database()

    def _ensure_db_directory(self):
        """Ensure database directory exists"""
        db_dir = os.path.dirname(self.db_path)
        if db_dir:
            os.makedirs(db_dir, exist_ok=True)

    @contextmanager
    def _get_connection(self):
        """Get database connection context manager"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except Exception as e:
            conn.rollback()
            raise e
        finally:
            conn.close()

    def _init_database(self):
        """Initialize database schema"""
        with self._get_connection() as conn:
            cursor = conn.cursor()

            # Events table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    source TEXT NOT NULL,
                    source_type TEXT NOT NULL,
                    level TEXT NOT NULL,
                    message TEXT NOT NULL,
                    raw_line TEXT,
                    metadata_json TEXT,
                    anomaly_score REAL DEFAULT 0.0,
                    is_anomaly INTEGER DEFAULT 0,
                    processed INTEGER DEFAULT 0,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                )
            ''')

            # Create index on timestamp
            cursor.execute('''
                CREATE INDEX IF NOT EXISTS idx_events_timestamp 
                ON events(timestamp)
            ''')

            # Create index on source_type
            cursor.execute('''
                CREATE INDEX IF NOT EXISTS idx_events_source_type 
                ON events(source_type)
            ''')

            # Create index on is_anomaly
            cursor.execute('''
                CREATE INDEX IF NOT EXISTS idx_events_is_anomaly 
                ON events(is_anomaly)
            ''')

            # Alerts table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    title TEXT NOT NULL,
                    description TEXT,
                    source TEXT,
                    source_type TEXT,
                    anomaly_score REAL DEFAULT 0.0,
                    recommended_action TEXT,
                    status TEXT DEFAULT 'new',
                    acknowledged_by TEXT,
                    acknowledged_at TEXT,
                    resolved_at TEXT,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                )
            ''')

            # Create index on alerts timestamp
            cursor.execute('''
                CREATE INDEX IF NOT EXISTS idx_alerts_timestamp 
                ON alerts(timestamp)
            ''')

            # Create index on alerts status
            cursor.execute('''
                CREATE INDEX IF NOT EXISTS idx_alerts_status 
                ON alerts(status)
            ''')

            # Create index on alerts severity
            cursor.execute('''
                CREATE INDEX IF NOT EXISTS idx_alerts_severity 
                ON alerts(severity)
            ''')

            # Threat indicators table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS threat_indicators (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    indicator_type TEXT NOT NULL,
                    value TEXT NOT NULL,
                    source TEXT,
                    confidence REAL DEFAULT 0.0,
                    description TEXT,
                    first_seen TEXT,
                    last_seen TEXT,
                    tags TEXT,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                    UNIQUE(indicator_type, value)
                )
            ''')

            # Create index on indicator value
            cursor.execute('''
                CREATE INDEX IF NOT EXISTS idx_threat_indicators_value 
                ON threat_indicators(value)
            ''')

            # Auto-response actions log
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS auto_response_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    target TEXT NOT NULL,
                    result TEXT,
                    success INTEGER DEFAULT 0,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                )
            ''')

            logger.info("Database initialized successfully")

    # ==================== Event Operations ====================

    def insert_event(self, event: Event) -> int:
        """Insert a new event"""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO events (
                    timestamp, source, source_type, level, message, 
                    raw_line, metadata_json, anomaly_score, is_anomaly, processed
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                event.timestamp.isoformat(),
                event.source,
                event.source_type,
                event.level,
                event.message,
                event.raw_line,
                event.metadata_json,
                event.anomaly_score,
                1 if event.is_anomaly else 0,
                1 if event.processed else 0
            ))
            return cursor.lastrowid

    def insert_events_batch(self, events: List[Event]) -> int:
        """Insert multiple events in batch"""
        if not events:
            return 0

        with self._get_connection() as conn:
            cursor = conn.cursor()
            data = [
                (
                    e.timestamp.isoformat(),
                    e.source,
                    e.source_type,
                    e.level,
                    e.message,
                    e.raw_line,
                    e.metadata_json,
                    e.anomaly_score,
                    1 if e.is_anomaly else 0,
                    1 if e.processed else 0
                )
                for e in events
            ]
            cursor.executemany('''
                INSERT INTO events (
                    timestamp, source, source_type, level, message, 
                    raw_line, metadata_json, anomaly_score, is_anomaly, processed
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', data)
            return len(events)

    def get_events(
        self,
        limit: int = 100,
        offset: int = 0,
        source_type: Optional[str] = None,
        is_anomaly: Optional[bool] = None,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None
    ) -> List[Event]:
        """Get events with filters"""
        with self._get_connection() as conn:
            cursor = conn.cursor()

            query = "SELECT * FROM events WHERE 1=1"
            params = []

            if source_type:
                query += " AND source_type = ?"
                params.append(source_type)

            if is_anomaly is not None:
                query += " AND is_anomaly = ?"
                params.append(1 if is_anomaly else 0)

            if start_time:
                query += " AND timestamp >= ?"
                params.append(start_time.isoformat())

            if end_time:
                query += " AND timestamp <= ?"
                params.append(end_time.isoformat())

            query += " ORDER BY timestamp DESC LIMIT ? OFFSET ?"
            params.extend([limit, offset])

            cursor.execute(query, params)
            rows = cursor.fetchall()

            return [self._row_to_event(row) for row in rows]

    def get_event_count(
        self,
        source_type: Optional[str] = None,
        is_anomaly: Optional[bool] = None,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None
    ) -> int:
        """Get total event count with filters"""
        with self._get_connection() as conn:
            cursor = conn.cursor()

            query = "SELECT COUNT(*) FROM events WHERE 1=1"
            params = []

            if source_type:
                query += " AND source_type = ?"
                params.append(source_type)

            if is_anomaly is not None:
                query += " AND is_anomaly = ?"
                params.append(1 if is_anomaly else 0)

            if start_time:
                query += " AND timestamp >= ?"
                params.append(start_time.isoformat())

            if end_time:
                query += " AND timestamp <= ?"
                params.append(end_time.isoformat())

            cursor.execute(query, params)
            return cursor.fetchone()[0]

    def _row_to_event(self, row: sqlite3.Row) -> Event:
        """Convert database row to Event object"""
        return Event(
            id=row['id'],
            timestamp=datetime.fromisoformat(row['timestamp']),
            source=row['source'],
            source_type=row['source_type'],
            level=row['level'],
            message=row['message'],
            raw_line=row['raw_line'] or "",
            metadata_json=row['metadata_json'] or "{}",
            anomaly_score=row['anomaly_score'],
            is_anomaly=bool(row['is_anomaly']),
            processed=bool(row['processed'])
        )

    # ==================== Alert Operations ====================

    def insert_alert(self, alert: Alert) -> int:
        """Insert a new alert"""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO alerts (
                    timestamp, severity, title, description, source,
                    source_type, anomaly_score, recommended_action, status,
                    acknowledged_by, acknowledged_at, resolved_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                alert.timestamp.isoformat(),
                alert.severity,
                alert.title,
                alert.description,
                alert.source,
                alert.source_type,
                alert.anomaly_score,
                alert.recommended_action,
                alert.status,
                alert.acknowledged_by or "",
                alert.acknowledged_at.isoformat() if alert.acknowledged_at else None,
                alert.resolved_at.isoformat() if alert.resolved_at else None
            ))
            return cursor.lastrowid

    def get_alerts(
        self,
        limit: int = 100,
        offset: int = 0,
        severity: Optional[str] = None,
        status: Optional[str] = None,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None
    ) -> List[Alert]:
        """Get alerts with filters"""
        with self._get_connection() as conn:
            cursor = conn.cursor()

            query = "SELECT * FROM alerts WHERE 1=1"
            params = []

            if severity:
                query += " AND severity = ?"
                params.append(severity)

            if status:
                query += " AND status = ?"
                params.append(status)

            if start_time:
                query += " AND timestamp >= ?"
                params.append(start_time.isoformat())

            if end_time:
                query += " AND timestamp <= ?"
                params.append(end_time.isoformat())

            query += " ORDER BY timestamp DESC LIMIT ? OFFSET ?"
            params.extend([limit, offset])

            cursor.execute(query, params)
            rows = cursor.fetchall()

            return [self._row_to_alert(row) for row in rows]

    def update_alert_status(self, alert_id: int, status: str, acknowledged_by: str = "") -> bool:
        """Update alert status"""
        with self._get_connection() as conn:
            cursor = conn.cursor()

            if status == 'acknowledged':
                cursor.execute('''
                    UPDATE alerts 
                    SET status = ?, acknowledged_by = ?, acknowledged_at = ?
                    WHERE id = ?
                ''', (status, acknowledged_by, datetime.now().isoformat(), alert_id))
            elif status == 'resolved':
                cursor.execute('''
                    UPDATE alerts 
                    SET status = ?, resolved_at = ?
                    WHERE id = ?
                ''', (status, datetime.now().isoformat(), alert_id))
            else:
                cursor.execute('''
                    UPDATE alerts SET status = ? WHERE id = ?
                ''', (status, alert_id))

            return cursor.rowcount > 0

    def get_alert_stats(self) -> Dict[str, Any]:
        """Get alert statistics"""
        with self._get_connection() as conn:
            cursor = conn.cursor()

            # Total alerts by severity
            cursor.execute('''
                SELECT severity, COUNT(*) as count 
                FROM alerts 
                GROUP BY severity
            ''')
            by_severity = {row['severity']: row['count']
                           for row in cursor.fetchall()}

            # Total alerts by status
            cursor.execute('''
                SELECT status, COUNT(*) as count 
                FROM alerts 
                GROUP BY status
            ''')
            by_status = {row['status']: row['count']
                         for row in cursor.fetchall()}

            # Alerts in last 24 hours
            yesterday = (datetime.now() - timedelta(days=1)).isoformat()
            cursor.execute('''
                SELECT COUNT(*) as count 
                FROM alerts 
                WHERE timestamp >= ?
            ''', (yesterday,))
            last_24h = cursor.fetchone()[0]

            return {
                'by_severity': by_severity,
                'by_status': by_status,
                'last_24h': last_24h,
                'total': sum(by_severity.values())
            }

    def _row_to_alert(self, row: sqlite3.Row) -> Alert:
        """Convert database row to Alert object"""
        return Alert(
            id=row['id'],
            timestamp=datetime.fromisoformat(row['timestamp']),
            severity=row['severity'],
            title=row['title'],
            description=row['description'],
            source=row['source'],
            source_type=row['source_type'],
            anomaly_score=row['anomaly_score'],
            recommended_action=row['recommended_action'],
            status=row['status'],
            acknowledged_by=row['acknowledged_by'] or "",
            acknowledged_at=datetime.fromisoformat(
                row['acknowledged_at']) if row['acknowledged_at'] else None,
            resolved_at=datetime.fromisoformat(
                row['resolved_at']) if row['resolved_at'] else None
        )

    # ==================== Threat Indicator Operations ====================

    def insert_threat_indicator(self, indicator: ThreatIndicator) -> int:
        """Insert or update threat indicator"""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO threat_indicators (
                    indicator_type, value, source, confidence, 
                    description, first_seen, last_seen, tags
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(indicator_type, value) DO UPDATE SET
                    confidence = excluded.confidence,
                    description = excluded.description,
                    last_seen = excluded.last_seen,
                    tags = excluded.tags
            ''', (
                indicator.indicator_type,
                indicator.value,
                indicator.source,
                indicator.confidence,
                indicator.description,
                indicator.first_seen.isoformat(),
                indicator.last_seen.isoformat(),
                indicator.tags
            ))
            return cursor.lastrowid

    def check_indicator(self, indicator_type: str, value: str) -> Optional[ThreatIndicator]:
        """Check if an indicator exists in the database"""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('''
                SELECT * FROM threat_indicators 
                WHERE indicator_type = ? AND value = ?
            ''', (indicator_type, value))
            row = cursor.fetchone()

            if row:
                return ThreatIndicator(
                    id=row['id'],
                    indicator_type=row['indicator_type'],
                    value=row['value'],
                    source=row['source'],
                    confidence=row['confidence'],
                    description=row['description'],
                    first_seen=datetime.fromisoformat(row['first_seen']),
                    last_seen=datetime.fromisoformat(row['last_seen']),
                    tags=row['tags']
                )
            return None

    # ==================== Cleanup Operations ====================

    def cleanup_old_events(self, days: int = 90) -> int:
        """Delete events older than specified days"""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cutoff = (datetime.now() - timedelta(days=days)).isoformat()
            cursor.execute('''
                DELETE FROM events 
                WHERE timestamp < ? AND is_anomaly = 0
            ''', (cutoff,))
            return cursor.rowcount

    def cleanup_old_alerts(self, days: int = 365) -> int:
        """Delete alerts older than specified days"""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cutoff = (datetime.now() - timedelta(days=days)).isoformat()
            cursor.execute('''
                DELETE FROM alerts 
                WHERE timestamp < ? AND status = 'resolved'
            ''', (cutoff,))
            return cursor.rowcount

    def get_database_size(self) -> int:
        """Get database file size in bytes"""
        if os.path.exists(self.db_path):
            return os.path.getsize(self.db_path)
        return 0


# Global database instance
db = Database()
