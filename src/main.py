"""
Main Entry Point - AI-Powered Threat Detection & Response System
"""
from typing import Optional
from datetime import datetime
import time
import threading
import signal
import argparse
from src.core.config import config
from src.core.logging_config import setup_logging, get_logger
from src.core.database import db, Event
from src.core.log_collector import LogCollector, LinuxLogCollector, WindowsLogCollector
from src.ml.engine import ml_engine
from src.alerts.manager import get_alert_manager
from src.auto_response.manager import get_auto_response_manager
from src.integrations.elk import get_elk_integration
from src.dashboard.app import create_dashboard
import os
import sys

# Add project root to path for imports
project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, project_root)


logger = get_logger("main")


class ThreatDetectionSystem:
    """Main threat detection system"""

    def __init__(self, config_path: Optional[str] = None):
        self.running = False
        self.collector: Optional[LogCollector] = None
        self.alert_manager = None
        self.auto_response = None
        self.elk = None
        self.dashboard = None
        self._processing_thread: Optional[threading.Thread] = None

        # Load configuration
        if config_path:
            config.load_config(config_path)

        # Setup logging
        sys_config = config.get_system_config()
        setup_logging(
            log_level=sys_config.log_level,
            log_to_file=True,
            log_to_console=True
        )

    def initialize(self):
        """Initialize all system components"""
        logger.info("Initializing AI Threat Detection System...")

        # Initialize alert manager
        self.alert_manager = get_alert_manager(config._config)
        logger.info("Alert manager initialized")

        # Initialize auto-response
        self.auto_response = get_auto_response_manager(config._config)
        logger.info("Auto-response manager initialized")

        # Initialize ELK integration
        self.elk = get_elk_integration(config._config)
        logger.info("ELK integration initialized")

        # Initialize log collector
        self.collector = LogCollector(config._config)

        # Add log sources from config
        log_sources = config.get_log_sources()

        for source_name, source_config in log_sources.items():
            if source_config.enabled:
                for path in source_config.paths:
                    if os.path.exists(path):
                        self.collector.add_log_source(path, "file")
                    else:
                        # Create sample log file for testing
                        os.makedirs(os.path.dirname(path), exist_ok=True)
                        with open(path, 'a') as f:
                            pass
                        logger.info(f"Created sample log file: {path}")
                        self.collector.add_log_source(path, "file")

        # Add sample log files if no sources configured
        if not self.collector._handlers:
            self._create_sample_logs()

        logger.info("System initialization complete")

    def _create_sample_logs(self):
        """Create sample log files for demonstration"""
        sample_logs = [
            "logs/auth.log",
            "logs/system.log",
            "logs/network.log"
        ]

        for log_file in sample_logs:
            os.makedirs(os.path.dirname(log_file), exist_ok=True)

            if not os.path.exists(log_file):
                with open(log_file, 'w') as f:
                    f.write(f"# Sample {os.path.basename(log_file)}\n")
                    f.write(f"# Generated on {datetime.now().isoformat()}\n")

                self.collector.add_log_source(log_file, "file")
                logger.info(f"Created sample log: {log_file}")

    def start(self):
        """Start the threat detection system"""
        if self.running:
            logger.warning("System already running")
            return

        logger.info("Starting AI Threat Detection System...")
        self.running = True

        # Start components
        self.collector.start()
        self.alert_manager.start()
        self.auto_response.start()
        self.elk.start()

        # Start processing thread
        self._processing_thread = threading.Thread(
            target=self._process_events, daemon=True)
        self._processing_thread.start()

        logger.info("System started successfully")

        # Print status
        self._print_status()

    def stop(self):
        """Stop the threat detection system"""
        if not self.running:
            return

        logger.info("Stopping AI Threat Detection System...")
        self.running = False

        # Stop components
        if self.collector:
            self.collector.stop()

        if self.alert_manager:
            self.alert_manager.stop()

        if self.auto_response:
            self.auto_response.stop()

        if self.elk:
            self.elk.stop()

        # Save ML models
        ml_engine.save_models()

        logger.info("System stopped")

    def _process_events(self):
        """Process events from collector"""
        batch = []
        batch_size = 10
        batch_timeout = 5

        while self.running:
            try:
                # Get event from collector
                event = self.collector.get_event(timeout=1)

                if event:
                    batch.append(event)

                # Process batch if full or timeout
                if len(batch) >= batch_size or (batch and self.collector.get_queue_size() == 0):
                    self._analyze_batch(batch)
                    batch = []

            except Exception as e:
                logger.error(f"Error processing events: {e}")
                time.sleep(1)

    def _analyze_batch(self, events):
        """Analyze a batch of events for anomalies"""
        if not events:
            return

        # Convert to Event objects for ML engine
        event_objects = []
        for entry in events:
            event = Event(
                timestamp=entry.timestamp,
                source=entry.source,
                source_type=entry.source_type,
                level=entry.level,
                message=entry.message,
                raw_line=entry.raw_line,
                metadata_json=str(entry.metadata)
            )
            event_objects.append(event)

        # Analyze with ML engine
        results = ml_engine.predict(event_objects)

        # Process results
        for i, result in enumerate(results):
            if result.get('is_anomaly', False):
                event = event_objects[i]
                anomaly_score = result.get('anomaly_score', 0)

                # Update event with anomaly info
                event.is_anomaly = True
                event.anomaly_score = anomaly_score

                # Save to database
                db.insert_event(event)

                # Index to Elasticsearch
                self.elk.index_event(event)

                # Create alert
                severity = self._get_severity(anomaly_score)
                alert = self.alert_manager.create_alert(
                    title=f"Anomaly Detected - {event.source_type}",
                    description=event.message[:200],
                    severity=severity,
                    source=event.source,
                    anomaly_score=anomaly_score,
                    raw_event=event.metadata
                )

                # Send alert
                self.alert_manager.send_alert(alert)

                # Auto-response
                if self.auto_response.enabled:
                    self.auto_response.handle_anomaly(
                        anomaly_score=anomaly_score,
                        source=event.source,
                        source_type=event.source_type,
                        metadata=event.metadata
                    )

                logger.warning(
                    f"Anomaly detected: score={anomaly_score:.2f}, source={event.source}")
            else:
                # Save normal events too
                event = event_objects[i]
                db.insert_event(event)

        logger.debug(f"Processed {len(events)} events")

    def _get_severity(self, anomaly_score: float) -> str:
        """Determine severity based on anomaly score"""
        if anomaly_score >= 0.9:
            return "critical"
        elif anomaly_score >= 0.7:
            return "high"
        elif anomaly_score >= 0.5:
            return "medium"
        elif anomaly_score >= 0.3:
            return "low"
        else:
            return "info"

    def _print_status(self):
        """Print system status"""
        print("\n" + "="*60)
        print("  🛡️  AI-Powered Threat Detection System")
        print("="*60)
        print(f"\n  System Status: RUNNING")
        print(f"  Version: {config.get('system.version', '1.0.0')}")
        print(f"  Log Sources: {len(self.collector._handlers)}")
        print(f"  ML Models: {len(ml_engine.detectors)}")
        print(f"  Alert Channels: {len(self.alert_manager.notifiers)}")
        print(
            f"\n  Dashboard: http://localhost:{config.get('dashboard.port', 5000)}")
        print(
            f"  API: http://localhost:{config.get('dashboard.port', 5000)}/api")
        print("\n" + "="*60 + "\n")

    def run_dashboard(self):
        """Run the web dashboard"""
        self.dashboard = create_dashboard(config._config)
        dash_config = config.get_dashboard_config()
        self.dashboard.run(
            host=dash_config.host,
            port=dash_config.port,
            debug=dash_config.debug
        )

    def train_ml_models(self, events: list = None):
        """Train ML models with historical data"""
        logger.info("Training ML models...")

        # Get events from database
        if events is None:
            events = db.get_events(limit=1000)

        if len(events) < 10:
            logger.warning("Not enough events for training")
            return {'status': 'error', 'error': 'Insufficient data'}

        # Train models
        results = ml_engine.train(events)

        # Save models
        ml_engine.save_models()

        logger.info(f"ML training complete: {results}")
        return results

    def get_status(self) -> dict:
        """Get system status"""
        return {
            'running': self.running,
            'collector': self.collector.get_stats() if self.collector else {},
            'ml_models': ml_engine.get_model_info(),
            'alerts': self.alert_manager.get_alert_stats() if self.alert_manager else {},
            'auto_response': self.auto_response.get_stats() if self.auto_response else {},
            'elk': self.elk.get_stats() if self.elk else {}
        }


# Global system instance
system: Optional[ThreatDetectionSystem] = None


def signal_handler(signum, frame):
    """Handle shutdown signals"""
    global system
    print("\nShutting down...")
    if system:
        system.stop()
    sys.exit(0)


def main():
    """Main entry point"""
    global system

    # Parse arguments
    parser = argparse.ArgumentParser(
        description="AI-Powered Threat Detection System")
    parser.add_argument('--config', '-c', help='Path to configuration file')
    parser.add_argument('--dashboard', '-d',
                        action='store_true', help='Run dashboard only')
    parser.add_argument('--train', '-t', action='store_true',
                        help='Train ML models')
    parser.add_argument('--version', '-v',
                        action='store_true', help='Show version')

    args = parser.parse_args()

    if args.version:
        print("AI Threat Detection System v1.0.0")
        return

    # Setup signal handlers
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)

    # Create and initialize system
    system = ThreatDetectionSystem(args.config)
    system.initialize()

    if args.train:
        # Train models and exit
        system.train_ml_models()
        return

    if args.dashboard:
        # Run dashboard only
        system.run_dashboard()
    else:
        # Run full system
        system.start()

        # Keep main thread alive
        try:
            while system.running:
                time.sleep(1)
        except KeyboardInterrupt:
            pass
        finally:
            system.stop()


if __name__ == '__main__':
    main()
