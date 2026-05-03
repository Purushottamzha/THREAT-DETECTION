"""
Web Dashboard - Flask-based web interface for threat monitoring
"""
import json
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any
from flask import Flask, render_template, jsonify, request, redirect, url_for
from flask_socketio import SocketIO, emit
from src.core.logging_config import get_logger
from src.core.database import db, Event, Alert
import os
import sys

# Add project root to path for imports
project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, project_root)


logger = get_logger("dashboard")


class Dashboard:
    """Dashboard application"""

    def __init__(self, config: Dict):
        self.config = config
        self.app = Flask(__name__)
        self.socketio = SocketIO(self.app, cors_allowed_origins="*")

        # Configure Flask
        dash_config = config.get('dashboard', {})
        self.app.config['SECRET_KEY'] = dash_config.get(
            'secret_key', 'threat-detection-secret')
        self.app.config['DEBUG'] = dash_config.get('debug', False)

        # Store config for routes
        self.app.config['DASHBOARD_CONFIG'] = config

        self._setup_routes()
        self._setup_socket_events()

    def _setup_routes(self):
        """Setup Flask routes"""

        @self.app.route('/')
        def index():
            """Main dashboard page"""
            return render_template('index.html')

        @self.app.route('/api/events')
        def get_events():
            """Get events API"""
            limit = request.args.get('limit', 100, type=int)
            offset = request.args.get('offset', 0, type=int)
            source_type = request.args.get('source_type')
            is_anomaly = request.args.get('is_anomaly')

            # Convert string to bool
            if is_anomaly is not None:
                is_anomaly = is_anomaly.lower() == 'true'

            events = db.get_events(
                limit=limit,
                offset=offset,
                source_type=source_type,
                is_anomaly=is_anomaly
            )

            return jsonify({
                'events': [self._event_to_dict(e) for e in events],
                'total': db.get_event_count(source_type=source_type, is_anomaly=is_anomaly)
            })

        @self.app.route('/api/alerts')
        def get_alerts():
            """Get alerts API"""
            limit = request.args.get('limit', 50, type=int)
            offset = request.args.get('offset', 0, type=int)
            severity = request.args.get('severity')
            status = request.args.get('status')

            alerts = db.get_alerts(
                limit=limit,
                offset=offset,
                severity=severity,
                status=status
            )

            return jsonify({
                'alerts': [self._alert_to_dict(a) for a in alerts],
                'stats': db.get_alert_stats()
            })

        @self.app.route('/api/alerts/<int:alert_id>/acknowledge', methods=['POST'])
        def acknowledge_alert(alert_id):
            """Acknowledge an alert"""
            data = request.get_json() or {}
            acknowledged_by = data.get('acknowledged_by', 'unknown')

            success = db.update_alert_status(
                alert_id, 'acknowledged', acknowledged_by)
            return jsonify({'success': success})

        @self.app.route('/api/alerts/<int:alert_id>/resolve', methods=['POST'])
        def resolve_alert(alert_id):
            """Resolve an alert"""
            success = db.update_alert_status(alert_id, 'resolved')
            return jsonify({'success': success})

        @self.app.route('/api/stats')
        def get_stats():
            """Get dashboard statistics"""
            # Event stats
            now = datetime.now()
            last_24h = now - timedelta(hours=24)
            last_7d = now - timedelta(days=7)

            total_events = db.get_event_count()
            events_24h = db.get_event_count(start_time=last_24h)
            anomalies_24h = db.get_event_count(
                start_time=last_24h, is_anomaly=True)

            # Alert stats
            alert_stats = db.get_alert_stats()

            # Get recent alerts
            recent_alerts = db.get_alerts(limit=5)

            return jsonify({
                'events': {
                    'total': total_events,
                    'last_24h': events_24h,
                    'anomalies_24h': anomalies_24h
                },
                'alerts': alert_stats,
                'recent_alerts': [self._alert_to_dict(a) for a in recent_alerts],
                'timestamp': now.isoformat()
            })

        @self.app.route('/api/charts/timeline')
        def get_timeline():
            """Get alert timeline data"""
            days = request.args.get('days', 7, type=int)
            start_time = datetime.now() - timedelta(days=days)

            alerts = db.get_alerts(start_time=start_time)

            # Group by day
            timeline = {}
            for alert in alerts:
                day = alert.timestamp.strftime('%Y-%m-%d')
                if day not in timeline:
                    timeline[day] = {'total': 0, 'critical': 0,
                                     'high': 0, 'medium': 0, 'low': 0, 'info': 0}

                timeline[day]['total'] += 1
                severity = alert.severity.lower()
                if severity in timeline[day]:
                    timeline[day][severity] += 1

            return jsonify(timeline)

        @self.app.route('/api/charts/severity')
        def get_severity_distribution():
            """Get severity distribution"""
            alert_stats = db.get_alert_stats()
            return jsonify(alert_stats.get('by_severity', {}))

        @self.app.route('/api/charts/top-sources')
        def get_top_sources():
            """Get top alert sources"""
            alerts = db.get_alerts(limit=100)

            sources = {}
            for alert in alerts:
                source = alert.source or 'unknown'
                sources[source] = sources.get(source, 0) + 1

            # Sort and limit
            sorted_sources = sorted(
                sources.items(), key=lambda x: x[1], reverse=True)[:10]
            return jsonify(dict(sorted_sources))

        @self.app.route('/health')
        def health():
            """Health check endpoint"""
            return jsonify({'status': 'healthy', 'timestamp': datetime.now().isoformat()})

    def _setup_socket_events(self):
        """Setup SocketIO events"""

        @self.socketio.on('connect')
        def handle_connect():
            logger.info("Client connected")

        @self.socketio.on('disconnect')
        def handle_disconnect():
            logger.info("Client disconnected")

        @self.socketio.on('request_update')
        def handle_update_request():
            """Handle client requesting update"""
            self.emit_stats()

    def _event_to_dict(self, event: Event) -> Dict:
        """Convert Event to dictionary"""
        return {
            'id': event.id,
            'timestamp': event.timestamp.isoformat(),
            'source': event.source,
            'source_type': event.source_type,
            'level': event.level,
            'message': event.message,
            'anomaly_score': event.anomaly_score,
            'is_anomaly': event.is_anomaly
        }

    def _alert_to_dict(self, alert: Alert) -> Dict:
        """Convert Alert to dictionary"""
        return {
            'id': alert.id,
            'timestamp': alert.timestamp.isoformat(),
            'severity': alert.severity,
            'title': alert.title,
            'description': alert.description,
            'source': alert.source,
            'anomaly_score': alert.anomaly_score,
            'status': alert.status,
            'acknowledged_by': alert.acknowledged_by,
            'recommended_action': alert.recommended_action
        }

    def emit_stats(self):
        """Emit statistics to all connected clients"""
        try:
            stats = {
                'events': {
                    'total': db.get_event_count(),
                    'queue_size': 0  # Would get from collector
                },
                'alerts': db.get_alert_stats(),
                'timestamp': datetime.now().isoformat()
            }
            self.socketio.emit('stats_update', stats)
        except Exception as e:
            logger.error(f"Error emitting stats: {e}")

    def run(self, host: str = None, port: int = None, debug: bool = None):
        """Run the dashboard"""
        dash_config = self.config.get('dashboard', {})

        host = host or dash_config.get('host', '0.0.0.0')
        port = port or dash_config.get('port', 5000)
        debug = debug if debug is not None else dash_config.get('debug', False)

        logger.info(f"Starting dashboard on {host}:{port}")
        self.socketio.run(self.app, host=host, port=port, debug=debug)

    def start_background_emitter(self):
        """Start background thread to emit stats"""
        import threading

        def emit_loop():
            while True:
                self.emit_stats()
                import time
                time.sleep(5)

        thread = threading.Thread(target=emit_loop, daemon=True)
        thread.start()


def create_dashboard(config: Dict) -> Dashboard:
    """Create dashboard instance"""
    return Dashboard(config)


# Create Flask app for WSGI
def create_app(config: Dict = None) -> Flask:
    """Create Flask application for WSGI"""
    if config is None:
        from ..core.config import config as global_config
        config = global_config._config

    dashboard = Dashboard(config)
    return dashboard.app
