"""
Configuration Manager - Loads and manages system configuration
"""
import os
import yaml
from pathlib import Path
from typing import Dict, Any, Optional
from dataclasses import dataclass, field


@dataclass
class SystemConfig:
    """System configuration"""
    name: str = "AI Threat Detection System"
    version: str = "1.0.0"
    debug: bool = False
    log_level: str = "INFO"
    environment: str = "production"


@dataclass
class LogSourceConfig:
    """Log source configuration"""
    enabled: bool = True
    paths: list = field(default_factory=list)
    watch_directories: list = field(default_factory=list)


@dataclass
class MLConfig:
    """ML Engine configuration"""
    enabled: bool = True
    contamination: float = 0.1
    n_estimators: int = 100
    max_samples: int = 256
    encoding_dim: int = 32
    epochs: int = 50
    batch_size: int = 32
    learning_rate: float = 0.001


@dataclass
class AlertConfig:
    """Alert system configuration"""
    enabled: bool = True
    email_enabled: bool = True
    telegram_enabled: bool = True
    discord_enabled: bool = True
    webhook_enabled: bool = False


@dataclass
class AutoResponseConfig:
    """Auto response configuration"""
    enabled: bool = True
    block_ip_enabled: bool = True
    kill_process_enabled: bool = True
    lock_account_enabled: bool = True
    quarantine_file_enabled: bool = True


@dataclass
class DashboardConfig:
    """Dashboard configuration"""
    host: str = "0.0.0.0"
    port: int = 5000
    debug: bool = False
    secret_key: str = "change-this-in-production"


@dataclass
class ElasticsearchConfig:
    """Elasticsearch configuration"""
    enabled: bool = True
    hosts: list = field(default_factory=lambda: ["http://localhost:9200"])
    index_prefix: str = "threat_detection"
    username: str = ""
    password: str = ""


@dataclass
class RedisConfig:
    """Redis configuration"""
    enabled: bool = True
    host: str = "localhost"
    port: int = 6379
    db: int = 0
    password: str = ""


class ConfigManager:
    """Configuration manager for the threat detection system"""
    
    _instance: Optional['ConfigManager'] = None
    _config: Dict[str, Any] = {}
    
    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance
    
    def __init__(self):
        if not self._config:
            self.load_config()
    
    def load_config(self, config_path: Optional[str] = None) -> None:
        """Load configuration from YAML file"""
        if config_path is None:
            # Try multiple config locations
            possible_paths = [
                "config/settings.yaml",
                "config/settings.yml",
                "../config/settings.yaml",
                os.path.join(os.path.dirname(__file__), "..", "..", "config", "settings.yaml")
            ]
            
            for path in possible_paths:
                if os.path.exists(path):
                    config_path = path
                    break
        
        if config_path and os.path.exists(config_path):
            with open(config_path, 'r') as f:
                self._config = yaml.safe_load(f)
        else:
            # Use default configuration
            self._config = self._get_default_config()
    
    def _get_default_config(self) -> Dict[str, Any]:
        """Get default configuration"""
        return {
            'system': {
                'name': 'AI Threat Detection System',
                'version': '1.0.0',
                'debug': False,
                'log_level': 'INFO',
                'environment': 'production'
            },
            'log_sources': {
                'linux': {'enabled': True, 'paths': ['/var/log/auth.log']},
                'windows': {'enabled': True, 'event_logs': ['Security', 'System']},
                'network': {'enabled': False},
                'custom': {'enabled': True, 'paths': []}
            },
            'ml_engine': {
                'models': {
                    'isolation_forest': {
                        'enabled': True,
                        'contamination': 0.1,
                        'n_estimators': 100
                    }
                }
            },
            'alerts': {
                'email': {'enabled': False},
                'telegram': {'enabled': False},
                'discord': {'enabled': False}
            },
            'auto_response': {
                'enabled': True,
                'block_ip': {'enabled': True}
            },
            'dashboard': {
                'host': '0.0.0.0',
                'port': 5000,
                'debug': False
            },
            'elasticsearch': {
                'enabled': False,
                'hosts': ['http://localhost:9200']
            },
            'redis': {
                'enabled': False,
                'host': 'localhost',
                'port': 6379
            }
        }
    
    def get(self, key: str, default: Any = None) -> Any:
        """Get configuration value by key"""
        keys = key.split('.')
        value = self._config
        
        for k in keys:
            if isinstance(value, dict):
                value = value.get(k, default)
            else:
                return default
        
        return value
    
    def get_system_config(self) -> SystemConfig:
        """Get system configuration"""
        sys_config = self._config.get('system', {})
        return SystemConfig(
            name=sys_config.get('name', 'AI Threat Detection System'),
            version=sys_config.get('version', '1.0.0'),
            debug=sys_config.get('debug', False),
            log_level=sys_config.get('log_level', 'INFO'),
            environment=sys_config.get('environment', 'production')
        )
    
    def get_log_sources(self) -> Dict[str, LogSourceConfig]:
        """Get log source configurations"""
        sources = {}
        log_sources = self._config.get('log_sources', {})
        
        for name, config in log_sources.items():
            sources[name] = LogSourceConfig(
                enabled=config.get('enabled', True),
                paths=config.get('paths', []),
                watch_directories=config.get('watch_directories', [])
            )
        
        return sources
    
    def get_ml_config(self) -> MLConfig:
        """Get ML engine configuration"""
        ml_config = self._config.get('ml_engine', {})
        models = ml_config.get('models', {})
        if_model = models.get('isolation_forest', {})
        
        return MLConfig(
            enabled=ml_config.get('enabled', True),
            contamination=if_model.get('contamination', 0.1),
            n_estimators=if_model.get('n_estimators', 100),
            max_samples=if_model.get('max_samples', 256),
            encoding_dim=ml_config.get('encoding_dim', 32),
            epochs=ml_config.get('epochs', 50),
            batch_size=ml_config.get('batch_size', 32),
            learning_rate=ml_config.get('learning_rate', 0.001)
        )
    
    def get_alert_config(self) -> AlertConfig:
        """Get alert configuration"""
        alerts = self._config.get('alerts', {})
        
        return AlertConfig(
            enabled=alerts.get('enabled', True),
            email_enabled=alerts.get('email', {}).get('enabled', True),
            telegram_enabled=alerts.get('telegram', {}).get('enabled', True),
            discord_enabled=alerts.get('discord', {}).get('enabled', True),
            webhook_enabled=alerts.get('webhook', {}).get('enabled', False)
        )
    
    def get_auto_response_config(self) -> AutoResponseConfig:
        """Get auto response configuration"""
        ar = self._config.get('auto_response', {})
        
        return AutoResponseConfig(
            enabled=ar.get('enabled', True),
            block_ip_enabled=ar.get('block_ip', {}).get('enabled', True),
            kill_process_enabled=ar.get('kill_process', {}).get('enabled', True),
            lock_account_enabled=ar.get('lock_account', {}).get('enabled', True),
            quarantine_file_enabled=ar.get('quarantine_file', {}).get('enabled', True)
        )
    
    def get_dashboard_config(self) -> DashboardConfig:
        """Get dashboard configuration"""
        dash = self._config.get('dashboard', {})
        
        return DashboardConfig(
            host=dash.get('host', '0.0.0.0'),
            port=dash.get('port', 5000),
            debug=dash.get('debug', False),
            secret_key=dash.get('secret_key', 'change-this-in-production')
        )
    
    def get_elasticsearch_config(self) -> ElasticsearchConfig:
        """Get Elasticsearch configuration"""
        es = self._config.get('elasticsearch', {})
        
        return ElasticsearchConfig(
            enabled=es.get('enabled', True),
            hosts=es.get('hosts', ['http://localhost:9200']),
            index_prefix=es.get('index_prefix', 'threat_detection'),
            username=es.get('username', ''),
            password=es.get('password', '')
        )
    
    def get_redis_config(self) -> RedisConfig:
        """Get Redis configuration"""
        redis = self._config.get('redis', {})
        
        return RedisConfig(
            enabled=redis.get('enabled', True),
            host=redis.get('host', 'localhost'),
            port=redis.get('port', 6379),
            db=redis.get('db', 0),
            password=redis.get('password', '')
        )
    
    def reload(self) -> None:
        """Reload configuration from file"""
        self._config = {}
        self.load_config()


# Global config instance
config = ConfigManager()