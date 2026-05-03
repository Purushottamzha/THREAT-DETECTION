"""
ELK Stack Integration - Elasticsearch, Logstash, Kibana integration
"""
import json
from datetime import datetime
from typing import Dict, List, Optional, Any
from queue import Queue
import threading
from elasticsearch import Elasticsearch
from elasticsearch.helpers import bulk
from src.core.logging_config import get_logger
from src.core.database import Event, Alert
import os
import sys

# Add project root to path for imports
project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, project_root)


logger = get_logger("elk_integration")


class ElasticsearchClient:
    """Elasticsearch client for storing and querying data"""

    def __init__(self, config: Dict):
        self.config = config
        self.enabled = config.get('enabled', False)
        self.hosts = config.get('hosts', ['http://localhost:9200'])
        self.index_prefix = config.get('index_prefix', 'threat_detection')
        self.username = config.get('username', '')
        self.password = config.get('password', '')
        self.use_ssl = config.get('use_ssl', False)
        self.verify_certs = config.get('verify_certs', True)

        self.client: Optional[Elasticsearch] = None
        self._connect()

    def _connect(self):
        """Connect to Elasticsearch"""
        if not self.enabled:
            logger.info("Elasticsearch integration disabled")
            return

        try:
            kwargs = {
                'hosts': self.hosts,
                'verify_certs': self.verify_certs
            }

            if self.username and self.password:
                kwargs['basic_auth'] = (self.username, self.password)

            if self.use_ssl:
                kwargs['use_ssl'] = True

            self.client = Elasticsearch(**kwargs)

            # Test connection
            if self.client.ping():
                logger.info(f"Connected to Elasticsearch: {self.hosts}")
                self._create_indices()
            else:
                logger.warning("Elasticsearch ping failed")
                self.client = None

        except Exception as e:
            logger.error(f"Failed to connect to Elasticsearch: {e}")
            self.client = None

    def _create_indices(self):
        """Create necessary indices"""
        if not self.client:
            return

        indices_config = self.config.get('indices', {})

        # Events index
        events_index = f"{self.index_prefix}-events"
        if not self.client.indices.exists(index=events_index):
            self.client.indices.create(
                index=events_index,
                body={
                    'mappings': {
                        'properties': {
                            'timestamp': {'type': 'date'},
                            'source': {'type': 'keyword'},
                            'source_type': {'type': 'keyword'},
                            'level': {'type': 'keyword'},
                            'message': {'type': 'text'},
                            'raw_line': {'type': 'text'},
                            'metadata': {'type': 'object'},
                            'anomaly_score': {'type': 'float'},
                            'is_anomaly': {'type': 'boolean'}
                        }
                    },
                    'settings': {
                        'number_of_shards': indices_config.get('events', {}).get('shards', 1),
                        'number_of_replicas': indices_config.get('events', {}).get('replicas', 0)
                    }
                }
            )
            logger.info(f"Created index: {events_index}")

        # Alerts index
        alerts_index = f"{self.index_prefix}-alerts"
        if not self.client.indices.exists(index=alerts_index):
            self.client.indices.create(
                index=alerts_index,
                body={
                    'mappings': {
                        'properties': {
                            'timestamp': {'type': 'date'},
                            'severity': {'type': 'keyword'},
                            'title': {'type': 'text'},
                            'description': {'type': 'text'},
                            'source': {'type': 'keyword'},
                            'source_type': {'type': 'keyword'},
                            'anomaly_score': {'type': 'float'},
                            'recommended_action': {'type': 'text'},
                            'status': {'type': 'keyword'}
                        }
                    },
                    'settings': {
                        'number_of_shards': indices_config.get('alerts', {}).get('shards', 1),
                        'number_of_replicas': indices_config.get('alerts', {}).get('replicas', 0)
                    }
                }
            )
            logger.info(f"Created index: {alerts_index}")

    def index_event(self, event: Event) -> bool:
        """Index a security event"""
        if not self.client:
            return False

        try:
            doc = {
                'timestamp': event.timestamp.isoformat(),
                'source': event.source,
                'source_type': event.source_type,
                'level': event.level,
                'message': event.message,
                'raw_line': event.raw_line,
                'metadata': json.loads(event.metadata_json) if event.metadata_json else {},
                'anomaly_score': event.anomaly_score,
                'is_anomaly': event.is_anomaly
            }

            self.client.index(
                index=f"{self.index_prefix}-events",
                document=doc,
                id=event.id
            )

            return True

        except Exception as e:
            logger.error(f"Failed to index event: {e}")
            return False

    def index_events_bulk(self, events: List[Event]) -> int:
        """Bulk index events"""
        if not self.client or not events:
            return 0

        actions = []
        for event in events:
            doc = {
                '_index': f"{self.index_prefix}-events",
                '_id': event.id,
                '_source': {
                    'timestamp': event.timestamp.isoformat(),
                    'source': event.source,
                    'source_type': event.source_type,
                    'level': event.level,
                    'message': event.message,
                    'raw_line': event.raw_line,
                    'metadata': json.loads(event.metadata_json) if event.metadata_json else {},
                    'anomaly_score': event.anomaly_score,
                    'is_anomaly': event.is_anomaly
                }
            }
            actions.append(doc)

        try:
            success, failed = bulk(self.client, actions)
            return success

        except Exception as e:
            logger.error(f"Failed to bulk index events: {e}")
            return 0

    def index_alert(self, alert: Alert) -> bool:
        """Index an alert"""
        if not self.client:
            return False

        try:
            doc = {
                'timestamp': alert.timestamp.isoformat(),
                'severity': alert.severity,
                'title': alert.title,
                'description': alert.description,
                'source': alert.source,
                'source_type': alert.source_type,
                'anomaly_score': alert.anomaly_score,
                'recommended_action': alert.recommended_action,
                'status': alert.status
            }

            self.client.index(
                index=f"{self.index_prefix}-alerts",
                document=doc,
                id=alert.id
            )

            return True

        except Exception as e:
            logger.error(f"Failed to index alert: {e}")
            return False

    def search_events(
        self,
        query: Optional[Dict] = None,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        source_type: Optional[str] = None,
        is_anomaly: Optional[bool] = None,
        limit: int = 100
    ) -> List[Dict]:
        """Search events"""
        if not self.client:
            return []

        try:
            # Build query
            must = []

            if start_time or end_time:
                time_range = {}
                if start_time:
                    time_range['gte'] = start_time.isoformat()
                if end_time:
                    time_range['lte'] = end_time.isoformat()
                must.append({'range': {'timestamp': time_range}})

            if source_type:
                must.append({'term': {'source_type': source_type}})

            if is_anomaly is not None:
                must.append({'term': {'is_anomaly': is_anomaly}})

            if query:
                must.append({'query_string': query})

            body = {
                'query': {
                    'bool': {
                        'must': must if must else [{'match_all': {}}]
                    }
                },
                'sort': [{'timestamp': 'desc'}],
                'size': limit
            }

            result = self.client.search(
                index=f"{self.index_prefix}-events",
                body=body
            )

            return [hit['_source'] for hit in result['hits']['hits']]

        except Exception as e:
            logger.error(f"Failed to search events: {e}")
            return []

    def search_alerts(
        self,
        severity: Optional[str] = None,
        status: Optional[str] = None,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        limit: int = 100
    ) -> List[Dict]:
        """Search alerts"""
        if not self.client:
            return []

        try:
            must = []

            if start_time or end_time:
                time_range = {}
                if start_time:
                    time_range['gte'] = start_time.isoformat()
                if end_time:
                    time_range['lte'] = end_time.isoformat()
                must.append({'range': {'timestamp': time_range}})

            if severity:
                must.append({'term': {'severity': severity}})

            if status:
                must.append({'term': {'status': status}})

            body = {
                'query': {
                    'bool': {
                        'must': must if must else [{'match_all': {}}]
                    }
                },
                'sort': [{'timestamp': 'desc'}],
                'size': limit
            }

            result = self.client.search(
                index=f"{self.index_prefix}-alerts",
                body=body
            )

            return [hit['_source'] for hit in result['hits']['hits']]

        except Exception as e:
            logger.error(f"Failed to search alerts: {e}")
            return []

    def get_stats(self) -> Dict[str, Any]:
        """Get Elasticsearch statistics"""
        if not self.client:
            return {'connected': False}

        try:
            stats = self.client.cluster.health()
            return {
                'connected': True,
                'cluster_name': stats.get('cluster_name', ''),
                'status': stats.get('status', ''),
                'number_of_nodes': stats.get('number_of_nodes', 0)
            }
        except Exception as e:
            logger.error(f"Failed to get ES stats: {e}")
            return {'connected': False, 'error': str(e)}


class LogstashForwarder:
    """Forward logs to Logstash"""

    def __init__(self, config: Dict):
        self.config = config
        self.enabled = config.get('enabled', False)
        self.logstash_host = config.get('logstash_host', 'localhost')
        self.logstash_port = config.get('logstash_port', 5044)
        self.queue = Queue(maxsize=1000)
        self._running = False

    def start(self):
        """Start forwarder"""
        if not self.enabled:
            return

        self._running = True
        self._thread = threading.Thread(target=self._forward_loop, daemon=True)
        self._thread.start()

        logger.info("Logstash forwarder started")

    def stop(self):
        """Stop forwarder"""
        self._running = False
        if hasattr(self, '_thread'):
            self._thread.join(timeout=5)

        logger.info("Logstash forwarder stopped")

    def send(self, data: Dict) -> bool:
        """Send data to Logstash"""
        try:
            self.queue.put_nowait(data)
            return True
        except:
            return False

    def _forward_loop(self):
        """Forwarding loop"""
        import socket

        while self._running:
            try:
                data = self.queue.get(timeout=1)

                # In production, use beats or lumberjack protocol
                # This is a simplified TCP implementation
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.connect((self.logstash_host, self.logstash_port))
                sock.sendall(json.dumps(data).encode() + b'\n')
                sock.close()

            except Exception as e:
                logger.debug(f"Forward error: {e}")


class KibanaClient:
    """Kibana client for creating dashboards and visualizations"""

    def __init__(self, config: Dict):
        self.config = config
        self.enabled = config.get('enabled', False)
        self.kibana_url = config.get('kibana_url', 'http://localhost:5601')
        self.username = config.get('username', '')
        self.password = config.get('password', '')

    def create_dashboard(self, dashboard_id: str, title: str) -> bool:
        """Create a Kibana dashboard"""
        if not self.enabled:
            return False

        # This would use Kibana API in production
        logger.info(f"Would create Kibana dashboard: {title}")
        return True

    def create_visualization(self, viz_id: str, title: str, viz_type: str) -> bool:
        """Create a Kibana visualization"""
        if not self.enabled:
            return False

        logger.info(f"Would create Kibana visualization: {title}")
        return True


class ELKIntegration:
    """Main ELK Stack integration manager"""

    def __init__(self, config: Dict):
        self.config = config

        es_config = config.get('elasticsearch', {})
        self.elasticsearch = ElasticsearchClient(es_config)

        logstash_config = config.get('logstash', {})
        self.logstash = LogstashForwarder(logstash_config)

        kibana_config = config.get('kibana', {})
        self.kibana = KibanaClient(kibana_config)

        logger.info("ELK integration initialized")

    def start(self):
        """Start ELK integration"""
        self.logstash.start()
        logger.info("ELK integration started")

    def stop(self):
        """Stop ELK integration"""
        self.logstash.stop()
        logger.info("ELK integration stopped")

    def index_event(self, event: Event) -> bool:
        """Index event to Elasticsearch"""
        return self.elasticsearch.index_event(event)

    def index_alert(self, alert: Alert) -> bool:
        """Index alert to Elasticsearch"""
        return self.elasticsearch.index_alert(alert)

    def forward_to_logstash(self, data: Dict) -> bool:
        """Forward data to Logstash"""
        return self.logstash.send(data)

    def get_stats(self) -> Dict[str, Any]:
        """Get ELK integration statistics"""
        return {
            'elasticsearch': self.elasticsearch.get_stats(),
            'logstash': {
                'enabled': self.logstash.enabled,
                'queue_size': self.logstash.queue.qsize()
            },
            'kibana': {
                'enabled': self.kibana.enabled
            }
        }


# Global ELK integration instance
elk_integration = None


def get_elk_integration(config: Optional[Dict] = None) -> ELKIntegration:
    """Get or create ELK integration instance"""
    global elk_integration
    if elk_integration is None:
        elk_integration = ELKIntegration(config or {})
    return elk_integration
