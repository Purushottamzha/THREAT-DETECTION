"""
Alert System - Multi-channel notification system
"""
import smtplib
import asyncio
import aiohttp
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field
from queue import Queue
import threading
import time
from src.core.logging_config import get_logger
from src.core.database import Alert, db
import os
import sys

# Add project root to path for imports
project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, project_root)


logger = get_logger("alerts")


@dataclass
class AlertMessage:
    """Alert message to be sent"""
    id: str = ""
    title: str = ""
    description: str = ""
    severity: str = ""
    source: str = ""
    timestamp: datetime = None
    anomaly_score: float = 0.0
    recommended_action: str = ""
    raw_event: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self):
        if self.timestamp is None:
            self.timestamp = datetime.now()
        if not self.id:
            self.id = f"alert_{self.timestamp.strftime('%Y%m%d_%H%M%S')}"


class EmailNotifier:
    """Email notification handler"""

    def __init__(self, config: Dict):
        self.config = config
        self.enabled = config.get('enabled', False)
        self.smtp_host = config.get('smtp_host', '')
        self.smtp_port = config.get('smtp_port', 587)
        self.smtp_user = config.get('smtp_user', '')
        self.smtp_password = config.get('smtp_password', '')
        self.from_address = config.get('from_address', '')
        self.recipients = config.get('recipients', [])
        self.use_tls = config.get('use_tls', True)

    def send(self, alert: AlertMessage) -> bool:
        """Send email notification"""
        if not self.enabled:
            return False

        if not self.recipients:
            logger.warning("No email recipients configured")
            return False

        try:
            # Create message
            msg = MIMEMultipart('alternative')
            msg['Subject'] = f"[{alert.severity.upper()}] {alert.title}"
            msg['From'] = self.from_address
            msg['To'] = ', '.join(self.recipients)

            # Create HTML body
            html_body = self._create_html_body(alert)
            text_body = self._create_text_body(alert)

            msg.attach(MIMEText(text_body, 'plain'))
            msg.attach(MIMEText(html_body, 'html'))

            # Send email
            with smtplib.SMTP(self.smtp_host, self.smtp_port) as server:
                if self.use_tls:
                    server.starttls()
                server.login(self.smtp_user, self.smtp_password)
                server.send_message(msg)

            logger.info(f"Email alert sent: {alert.id}")
            return True

        except Exception as e:
            logger.error(f"Failed to send email: {e}")
            return False

    def _create_html_body(self, alert: AlertMessage) -> str:
        """Create HTML email body"""
        severity_colors = {
            'critical': '#FF0000',
            'high': '#FF6600',
            'medium': '#FFCC00',
            'low': '#0099FF',
            'info': '#00CC66'
        }
        color = severity_colors.get(alert.severity, '#000000')

        return f"""
        <html>
        <head>
            <style>
                body {{ font-family: Arial, sans-serif; }}
                .header {{ background-color: {color}; color: white; padding: 20px; }}
                .content {{ padding: 20px; }}
                .detail {{ margin: 10px 0; }}
                .label {{ font-weight: bold; }}
            </style>
        </head>
        <body>
            <div class="header">
                <h2>🚨 Security Alert: {alert.severity.upper()}</h2>
            </div>
            <div class="content">
                <h3>{alert.title}</h3>
                <div class="detail">
                    <span class="label">Alert ID:</span> {alert.id}
                </div>
                <div class="detail">
                    <span class="label">Timestamp:</span> {alert.timestamp.strftime('%Y-%m-%d %H:%M:%S')}
                </div>
                <div class="detail">
                    <span class="label">Source:</span> {alert.source}
                </div>
                <div class="detail">
                    <span class="label">Anomaly Score:</span> {alert.anomaly_score:.2f}
                </div>
                <div class="detail">
                    <span class="label">Description:</span><br>
                    {alert.description}
                </div>
                <div class="detail">
                    <span class="label">Recommended Action:</span><br>
                    {alert.recommended_action}
                </div>
            </div>
        </body>
        </html>
        """

    def _create_text_body(self, alert: AlertMessage) -> str:
        """Create plain text email body"""
        return f"""
Security Alert: {alert.severity.upper()}

{alert.title}

Alert ID: {alert.id}
Timestamp: {alert.timestamp.strftime('%Y-%m-%d %H:%M:%S')}
Source: {alert.source}
Anomaly Score: {alert.anomaly_score:.2f}

Description:
{alert.description}

Recommended Action:
{alert.recommended_action}
"""


class TelegramNotifier:
    """Telegram notification handler"""

    def __init__(self, config: Dict):
        self.config = config
        self.enabled = config.get('enabled', False)
        self.bot_token = config.get('bot_token', '')
        self.chat_ids = config.get('chat_ids', [])
        self.parse_mode = config.get('parse_mode', 'HTML')

    def send(self, alert: AlertMessage) -> bool:
        """Send Telegram notification"""
        if not self.enabled:
            return False

        if not self.bot_token or not self.chat_ids:
            logger.warning("Telegram not configured")
            return False

        message = self._format_message(alert)

        async def send_async():
            async with aiohttp.ClientSession() as session:
                for chat_id in self.chat_ids:
                    url = f"https://api.telegram.org/bot{self.bot_token}/sendMessage"
                    data = {
                        'chat_id': chat_id,
                        'text': message,
                        'parse_mode': self.parse_mode
                    }
                    try:
                        async with session.post(url, json=data) as resp:
                            if resp.status == 200:
                                logger.info(
                                    f"Telegram alert sent to {chat_id}")
                            else:
                                logger.error(
                                    f"Telegram API error: {resp.status}")
                    except Exception as e:
                        logger.error(f"Failed to send Telegram: {e}")

        # Run async function
        try:
            asyncio.run(send_async())
            return True
        except Exception as e:
            logger.error(f"Failed to send Telegram: {e}")
            return False

    def _format_message(self, alert: AlertMessage) -> str:
        """Format message for Telegram"""
        emoji = {
            'critical': '🔴',
            'high': '🟠',
            'medium': '🟡',
            'low': '🔵',
            'info': '🟢'
        }

        return f"""
{emoji.get(alert.severity, '⚠️')} <b>Security Alert</b>

<b>{alert.title}</b>

ID: {alert.id}
Severity: {alert.severity.upper()}
Source: {alert.source}
Score: {alert.anomaly_score:.2f}

{alert.description}

Action: {alert.recommended_action}
"""


class DiscordNotifier:
    """Discord webhook notification handler"""

    def __init__(self, config: Dict):
        self.config = config
        self.enabled = config.get('enabled', False)
        self.webhooks = config.get('webhooks', [])

    def send(self, alert: AlertMessage) -> bool:
        """Send Discord notification"""
        if not self.enabled:
            return False

        if not self.webhooks:
            logger.warning("No Discord webhooks configured")
            return False

        payload = self._create_payload(alert)

        async def send_async():
            async with aiohttp.ClientSession() as session:
                for webhook in self.webhooks:
                    url = webhook.get('url', '')
                    if not url:
                        continue

                    try:
                        async with session.post(url, json=payload) as resp:
                            if resp.status == 204:
                                logger.info(f"Discord alert sent")
                            else:
                                logger.error(
                                    f"Discord API error: {resp.status}")
                    except Exception as e:
                        logger.error(f"Failed to send Discord: {e}")

        try:
            asyncio.run(send_async())
            return True
        except Exception as e:
            logger.error(f"Failed to send Discord: {e}")
            return False

    def _create_payload(self, alert: AlertMessage) -> Dict:
        """Create Discord embed payload"""
        severity_colors = {
            'critical': 0xFF0000,
            'high': 0xFF6600,
            'medium': 0xFFCC00,
            'low': 0x0099FF,
            'info': 0x00CC66
        }

        return {
            'embeds': [{
                'title': f"🚨 {alert.title}",
                'color': severity_colors.get(alert.severity, 0x000000),
                'fields': [
                    {'name': 'Alert ID', 'value': alert.id, 'inline': True},
                    {'name': 'Severity', 'value': alert.severity.upper(),
                     'inline': True},
                    {'name': 'Source', 'value': alert.source, 'inline': True},
                    {'name': 'Anomaly Score',
                        'value': f"{alert.anomaly_score:.2f}", 'inline': True},
                    {'name': 'Timestamp', 'value': alert.timestamp.strftime(
                        '%Y-%m-%d %H:%M:%S'), 'inline': True},
                    {'name': 'Description', 'value': alert.description[:1000]},
                    {'name': 'Recommended Action',
                        'value': alert.recommended_action[:1000]}
                ],
                'footer': {'text': 'AI Threat Detection System'}
            }]
        }


class WebhookNotifier:
    """Generic webhook notification handler"""

    def __init__(self, config: Dict):
        self.config = config
        self.enabled = config.get('enabled', False)
        self.endpoints = config.get('endpoints', [])

    def send(self, alert: AlertMessage) -> bool:
        """Send webhook notification"""
        if not self.enabled:
            return False

        if not self.endpoints:
            logger.warning("No webhook endpoints configured")
            return False

        payload = {
            'alert_id': alert.id,
            'title': alert.title,
            'description': alert.description,
            'severity': alert.severity,
            'source': alert.source,
            'timestamp': alert.timestamp.isoformat(),
            'anomaly_score': alert.anomaly_score,
            'recommended_action': alert.recommended_action
        }

        async def send_async():
            async with aiohttp.ClientSession() as session:
                for endpoint in self.endpoints:
                    url = endpoint.get('url', '')
                    method = endpoint.get('method', 'POST')
                    headers = endpoint.get('headers', {})

                    if not url:
                        continue

                    try:
                        async with session.request(method, url, json=payload, headers=headers) as resp:
                            if resp.status < 400:
                                logger.info(f"Webhook sent to {url}")
                            else:
                                logger.error(f"Webhook error: {resp.status}")
                    except Exception as e:
                        logger.error(f"Failed to send webhook: {e}")

        try:
            asyncio.run(send_async())
            return True
        except Exception as e:
            logger.error(f"Failed to send webhook: {e}")
            return False


class AlertManager:
    """Main alert management system"""

    def __init__(self, config: Dict):
        self.config = config
        self.alert_queue: Queue = Queue(maxsize=1000)
        self.running = False
        self._processors: List[threading.Thread] = []

        # Initialize notifiers
        self.notifiers = []

        alert_config = config.get('alerts', {})

        # Email notifier
        email_cfg = alert_config.get('email', {})
        if email_cfg.get('enabled', False):
            self.notifiers.append(EmailNotifier(email_cfg))

        # Telegram notifier
        telegram_cfg = alert_config.get('telegram', {})
        if telegram_cfg.get('enabled', False):
            self.notifiers.append(TelegramNotifier(telegram_cfg))

        # Discord notifier
        discord_cfg = alert_config.get('discord', {})
        if discord_cfg.get('enabled', False):
            self.notifiers.append(DiscordNotifier(discord_cfg))

        # Webhook notifier
        webhook_cfg = alert_config.get('webhook', {})
        if webhook_cfg.get('enabled', False):
            self.notifiers.append(WebhookNotifier(webhook_cfg))

        logger.info(
            f"Alert manager initialized with {len(self.notifiers)} notifiers")

    def start(self):
        """Start alert processing"""
        if self.running:
            return

        self.running = True

        # Start processor threads
        for i in range(2):
            processor = threading.Thread(
                target=self._process_alerts, daemon=True)
            processor.start()
            self._processors.append(processor)

        logger.info("Alert manager started")

    def stop(self):
        """Stop alert processing"""
        self.running = False

        for processor in self._processors:
            processor.join(timeout=2)

        logger.info("Alert manager stopped")

    def create_alert(
        self,
        title: str,
        description: str,
        severity: str,
        source: str,
        anomaly_score: float,
        raw_event: Optional[Dict] = None
    ) -> AlertMessage:
        """Create a new alert"""
        # Determine recommended action based on severity
        recommended_action = self._get_recommended_action(severity, source)

        alert = AlertMessage(
            title=title,
            description=description,
            severity=severity,
            source=source,
            anomaly_score=anomaly_score,
            recommended_action=recommended_action,
            raw_event=raw_event or {}
        )

        return alert

    def send_alert(self, alert: AlertMessage) -> bool:
        """Queue an alert for sending"""
        try:
            self.alert_queue.put_nowait(alert)
            logger.debug(f"Alert queued: {alert.id}")
            return True
        except Exception as e:
            logger.error(f"Failed to queue alert: {e}")
            return False

    def _process_alerts(self):
        """Process alerts from queue"""
        while self.running:
            try:
                alert = self.alert_queue.get(timeout=1)

                # Save to database
                db_alert = Alert(
                    timestamp=alert.timestamp,
                    severity=alert.severity,
                    title=alert.title,
                    description=alert.description,
                    source=alert.source,
                    anomaly_score=alert.anomaly_score,
                    recommended_action=alert.recommended_action
                )
                db.insert_alert(db_alert)

                # Send via all notifiers
                for notifier in self.notifiers:
                    try:
                        notifier.send(alert)
                    except Exception as e:
                        logger.error(f"Notifier error: {e}")

                self.alert_queue.task_done()

            except Exception as e:
                # Queue empty or error
                pass

    def _get_recommended_action(self, severity: str, source: str) -> str:
        """Get recommended action based on severity"""
        actions = {
            'critical': "Immediate action required. Consider blocking the source IP and isolating affected systems.",
            'high': "Review the alert immediately. Enable enhanced monitoring and prepare incident response.",
            'medium': "Investigate the alert during business hours. Update firewall rules if necessary.",
            'low': "Log for future analysis. No immediate action required.",
            'info': "For informational purposes. Log and monitor."
        }

        return actions.get(severity, "Review and determine appropriate action.")

    def get_alert_stats(self) -> Dict[str, Any]:
        """Get alert statistics"""
        return db.get_alert_stats()

    def get_recent_alerts(self, limit: int = 10) -> List[Alert]:
        """Get recent alerts"""
        return db.get_alerts(limit=limit)

    def acknowledge_alert(self, alert_id: int, acknowledged_by: str) -> bool:
        """Acknowledge an alert"""
        return db.update_alert_status(alert_id, 'acknowledged', acknowledged_by)

    def resolve_alert(self, alert_id: int) -> bool:
        """Resolve an alert"""
        return db.update_alert_status(alert_id, 'resolved')


# Global alert manager instance
alert_manager = None


def get_alert_manager(config: Optional[Dict] = None) -> AlertManager:
    """Get or create alert manager instance"""
    global alert_manager
    if alert_manager is None:
        alert_manager = AlertManager(config or {})
    return alert_manager
