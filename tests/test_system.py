"""
Unit Tests for AI-Powered Threat Detection System
"""
import os
import sys
import pytest
import json
from datetime import datetime, timedelta
from unittest.mock import Mock, patch, MagicMock

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))


class TestConfigManager:
    """Tests for configuration manager"""

    def test_default_config(self):
        """Test default configuration"""
        from src.core.config import ConfigManager

        config = ConfigManager()
        assert config.get('system.name') == 'AI Threat Detection System'
        assert config.get('system.version') == '1.0.0'

    def test_get_system_config(self):
        """Test system config retrieval"""
        from src.core.config import ConfigManager

        config = ConfigManager()
        sys_config = config.get_system_config()

        assert sys_config.name == 'AI Threat Detection System'
        assert sys_config.version == '1.0.0'

    def test_get_dashboard_config(self):
        """Test dashboard config retrieval"""
        from src.core.config import ConfigManager

        config = ConfigManager()
        dash_config = config.get_dashboard_config()

        assert dash_config.host == '0.0.0.0'
        assert dash_config.port == 5000


class TestLogParser:
    """Tests for log parser"""

    def test_linux_auth_parser(self):
        """Test Linux auth log parsing"""
        from src.core.log_parser import LinuxAuthParser

        parser = LinuxAuthParser()

        # Test SSH failed login
        line = "Jan 15 12:30:45 server sshd[12345]: Failed password for root from 192.168.1.100 port 22"
        entry = parser.parse(line)

        assert entry is not None
        assert entry.source_type == 'linux'
        assert entry.level == 'WARNING'

    def test_linux_auth_parser_success(self):
        """Test Linux auth log parsing - successful login"""
        from src.core.log_parser import LinuxAuthParser

        parser = LinuxAuthParser()

        line = "Jan 15 12:30:45 server sshd[12345]: Accepted password for admin from 192.168.1.100 port 22"
        entry = parser.parse(line)

        assert entry is not None
        assert entry.level == 'INFO'

    def test_can_parse(self):
        """Test parser selection"""
        from src.core.log_parser import LinuxAuthParser

        parser = LinuxAuthParser()

        assert parser.can_parse("sshd[123]: Failed password")
        assert not parser.can_parse("random text")


class TestLogCollector:
    """Tests for log collector"""

    def test_collector_init(self):
        """Test collector initialization"""
        from src.core.log_collector import LogCollector

        collector = LogCollector()

        assert collector is not None
        assert collector.event_queue is not None
        assert not collector.running

    def test_add_log_source(self):
        """Test adding log source"""
        from src.core.log_collector import LogCollector

        collector = LogCollector()

        # Create a temp log file
        test_log = "logs/test.log"
        os.makedirs("logs", exist_ok=True)
        with open(test_log, 'w') as f:
            f.write("test log entry\n")

        collector.add_log_source(test_log, "file")

        assert test_log in collector._handlers


class TestMLEngine:
    """Tests for ML engine"""

    def test_ml_engine_init(self):
        """Test ML engine initialization"""
        from src.ml.engine import MLEngine

        engine = MLEngine()

        assert engine is not None
        assert len(engine.detectors) > 0

    def test_feature_vector(self):
        """Test feature vector creation"""
        from src.ml.engine import FeatureVector
        from src.core.database import Event

        # Create sample events
        events = [
            Event(
                timestamp=datetime.now(),
                source="test",
                source_type="linux",
                level="WARNING",
                message="Failed login attempt",
                metadata_json='{"ip": "192.168.1.100"}'
            )
        ]

        fv = FeatureVector.from_events(events)

        assert fv.login_attempts >= 0
        assert fv.failed_logins >= 0

    def test_isolation_forest(self):
        """Test Isolation Forest detector"""
        from src.ml.engine import IsolationForestDetector
        import numpy as np

        detector = IsolationForestDetector()

        # Train with sample data
        X = np.random.randn(100, 8)
        result = detector.train(X)

        assert result['status'] == 'success'
        assert detector.is_trained

    def test_predict_score(self):
        """Test anomaly scoring"""
        from src.ml.engine import IsolationForestDetector
        import numpy as np

        detector = IsolationForestDetector()

        # Train
        X = np.random.randn(100, 8)
        detector.train(X)

        # Predict
        X_test = np.random.randn(10, 8)
        scores = detector.predict_score(X_test)

        assert len(scores) == 10
        assert all(0 <= s <= 1 for s in scores)


class TestAlertManager:
    """Tests for alert manager"""

    def test_alert_manager_init(self):
        """Test alert manager initialization"""
        from src.alerts.manager import AlertManager

        config = {
            'alerts': {
                'email': {'enabled': False},
                'telegram': {'enabled': False},
                'discord': {'enabled': False}
            }
        }

        manager = AlertManager(config)

        assert manager is not None
        assert len(manager.notifiers) == 0

    def test_create_alert(self):
        """Test alert creation"""
        from src.alerts.manager import AlertManager

        config = {'alerts': {}}
        manager = AlertManager(config)

        alert = manager.create_alert(
            title="Test Alert",
            description="Test description",
            severity="high",
            source="test",
            anomaly_score=0.8
        )

        assert alert.title == "Test Alert"
        assert alert.severity == "high"
        assert alert.anomaly_score == 0.8

    def test_severity_mapping(self):
        """Test severity to action mapping"""
        from src.alerts.manager import AlertManager

        config = {'alerts': {}}
        manager = AlertManager(config)

        action = manager._get_recommended_action('critical', 'test')

        assert 'Immediate action' in action


class TestAutoResponse:
    """Tests for auto-response system"""

    def test_auto_response_init(self):
        """Test auto-response initialization"""
        from src.auto_response.manager import AutoResponseManager

        config = {
            'auto_response': {
                'enabled': True,
                'block_ip': {'enabled': True, 'whitelist': ['10.0.0.0/8']},
                'kill_process': {'enabled': True},
                'lock_account': {'enabled': True},
                'quarantine_file': {'enabled': True}
            }
        }

        ar = AutoResponseManager(config)

        assert ar.enabled
        assert ar.ip_blocker.enabled
        assert ar.process_killer.enabled

    def test_ip_whitelist(self):
        """Test IP whitelist checking"""
        from src.auto_response.manager import IPBlocker

        config = {
            'enabled': True,
            'whitelist': ['10.0.0.0/8', '192.168.0.0/16']
        }

        blocker = IPBlocker(config)

        assert blocker.is_whitelisted('10.0.0.1')
        assert blocker.is_whitelisted('192.168.1.1')
        assert not blocker.is_whitelisted('8.8.8.8')


class TestDatabase:
    """Tests for database"""

    def test_database_init(self):
        """Test database initialization"""
        from src.core.database import Database
        import tempfile

        # Use temp database
        with tempfile.NamedTemporaryFile(suffix='.db', delete=False) as tmp:
            db_path = tmp.name

        try:
            db = Database(db_path)

            # Check tables exist
            with db._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'")
                tables = [row[0] for row in cursor.fetchall()]

                assert 'events' in tables
                assert 'alerts' in tables
                assert 'threat_indicators' in tables
        finally:
            if os.path.exists(db_path):
                os.unlink(db_path)

    def test_insert_event(self):
        """Test event insertion"""
        from src.core.database import Event, Database
        import tempfile

        with tempfile.NamedTemporaryFile(suffix='.db', delete=False) as tmp:
            db_path = tmp.name

        try:
            db = Database(db_path)

            event = Event(
                timestamp=datetime.now(),
                source="test",
                source_type="linux",
                level="INFO",
                message="Test event"
            )

            event_id = db.insert_event(event)

            assert event_id > 0
        finally:
            if os.path.exists(db_path):
                os.unlink(db_path)

    def test_insert_alert(self):
        """Test alert insertion"""
        from src.core.database import Alert, Database
        import tempfile

        with tempfile.NamedTemporaryFile(suffix='.db', delete=False) as tmp:
            db_path = tmp.name

        try:
            db = Database(db_path)

            alert = Alert(
                timestamp=datetime.now(),
                severity="high",
                title="Test Alert",
                description="Test description",
                source="test"
            )

            alert_id = db.insert_alert(alert)

            assert alert_id > 0
        finally:
            if os.path.exists(db_path):
                os.unlink(db_path)


class TestDashboard:
    """Tests for dashboard"""

    def test_dashboard_init(self):
        """Test dashboard initialization"""
        from src.dashboard.app import Dashboard

        config = {
            'dashboard': {
                'host': '0.0.0.0',
                'port': 5000,
                'debug': False,
                'secret_key': 'test'
            }
        }

        dashboard = Dashboard(config)

        assert dashboard.app is not None
        assert dashboard.socketio is not None


class TestELKIntegration:
    """Tests for ELK integration"""

    def test_elk_init(self):
        """Test ELK integration initialization"""
        from src.integrations.elk import ELKIntegration

        config = {
            'elasticsearch': {'enabled': False},
            'logstash': {'enabled': False},
            'kibana': {'enabled': False}
        }

        elk = ELKIntegration(config)

        assert elk is not None


# Run tests
if __name__ == '__main__':
    pytest.main([__file__, '-v'])
