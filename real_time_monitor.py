import time
import logging
import threading
from datetime import datetime
from typing import Dict, List, Any, Callable
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from collections import defaultdict, deque

from config_manager import ConfigManager
from loganalyzer import LogAnalyzer
from threat_detection import AdvancedThreatDetector
from database_manager import DatabaseManager

class LogFileHandler(FileSystemEventHandler):
    """File system event handler for log file monitoring."""
    
    def __init__(self, monitor):
        self.monitor = monitor
        self.logger = logging.getLogger(__name__)
    
    def on_modified(self, event):
        """Handle file modification events."""
        if not event.is_directory and event.src_path == self.monitor.log_file_path:
            self.monitor.process_new_entries()

class RealTimeMonitor:
    """Real-time log monitoring and analysis system."""
    
    def __init__(self, log_file_path: str, config_manager: ConfigManager):
        self.log_file_path = log_file_path
        self.config_manager = config_manager
        self.logger = logging.getLogger(__name__)
        
        # Initialize components
        self.db_manager = DatabaseManager(config_manager.get_database_config())
        
        # Monitoring state
        self.is_monitoring = False
        self.observer = None
        self.last_position = 0
        
        # Alert thresholds
        self.alert_threshold = config_manager.get('real_time.alert_threshold', 5)
        self.monitoring_interval = config_manager.get('real_time.watch_interval', 1.0)
        
        # Real-time statistics
        self.request_counts = defaultdict(int)
        self.failed_login_counts = defaultdict(int)
        self.recent_requests = deque(maxlen=1000)
        self.alert_callbacks = []
        
        # Analysis cache
        self.last_analysis_time = datetime.now()
        self.analysis_cache = {}
        
        self._initialize_monitoring()
    
    def _initialize_monitoring(self):
        """Initialize monitoring state."""
        try:
            # Get current file position
            with open(self.log_file_path, 'r') as f:
                f.seek(0, 2)  # Seek to end
                self.last_position = f.tell()
            
            self.logger.info(f"Initialized monitoring for {self.log_file_path}")
        except Exception as e:
            self.logger.error(f"Failed to initialize monitoring: {e}")
            raise
    
    def add_alert_callback(self, callback: Callable[[Dict[str, Any]], None]):
        """Add callback function for alerts."""
        self.alert_callbacks.append(callback)
    
    def process_new_entries(self):
        """Process new log entries since last check."""
        try:
            with open(self.log_file_path, 'r') as f:
                f.seek(self.last_position)
                new_lines = f.readlines()
                self.last_position = f.tell()
            
            if not new_lines:
                return
            
            # Parse new entries
            new_entries = []
            for line in new_lines:
                entry = self._parse_log_line(line.strip())
                if entry:
                    new_entries.append(entry)
                    self._update_real_time_stats(entry)
            
            if new_entries:
                self.logger.info(f"Processed {len(new_entries)} new log entries")
                
                # Store in database
                self.db_manager.store_log_entries(new_entries)
                
                # Perform threat analysis
                self._analyze_new_threats(new_entries)
                
                # Check for alerts
                self._check_alert_conditions()
        
        except Exception as e:
            self.logger.error(f"Error processing new entries: {e}")
    
    def _parse_log_line(self, line: str) -> Dict[str, Any]:
        """Parse a single log line."""
        try:
            import re
            
            # Apache combined log format
            match = re.match(
                r'(\S+) .* \[(.+)\] "(\w+) (/\S*) HTTP/\d\.\d" (\d+) \d+ ?(.*)?', 
                line
            )
            
            if match:
                ip_address, timestamp, method, endpoint, status_code, extra_info = match.groups()
                is_failed_login = status_code == '401' or (extra_info and 'Invalid credentials' in extra_info)
                
                return {
                    'ip': ip_address,
                    'timestamp': timestamp,
                    'method': method,
                    'endpoint': endpoint,
                    'status_code': int(status_code),
                    'is_failed_login': is_failed_login,
                    'extra_info': extra_info
                }
        
        except Exception as e:
            self.logger.warning(f"Failed to parse log line: {line} - {e}")
        
        return None
    
    def _update_real_time_stats(self, entry: Dict[str, Any]):
        """Update real-time statistics."""
        ip = entry['ip']
        self.request_counts[ip] += 1
        self.recent_requests.append(entry)
        
        if entry.get('is_failed_login', False):
            self.failed_login_counts[ip] += 1
    
    def _analyze_new_threats(self, new_entries: List[Dict[str, Any]]):
        """Analyze new entries for threats."""
        try:
            # Get recent entries for analysis
            recent_entries = list(self.recent_entries)[-100:]  # Last 100 entries
            
            if len(recent_entries) < 10:
                return
            
            # Perform threat detection
            threat_detector = AdvancedThreatDetector(recent_entries)
            anomalies = threat_detector.ml_anomaly_detection()
            
            # Check for high-risk IPs
            suspicious_ips = {}
            for ip, count in self.failed_login_counts.items():
                if count >= self.alert_threshold:
                    suspicious_ips[ip] = count
            
            # Generate alerts if needed
            if anomalies or suspicious_ips:
                alert_data = {
                    'timestamp': datetime.now().isoformat(),
                    'anomalies': anomalies,
                    'suspicious_ips': suspicious_ips,
                    'new_entries_count': len(new_entries)
                }
                
                self._trigger_alerts(alert_data)
        
        except Exception as e:
            self.logger.error(f"Error in threat analysis: {e}")
    
    def _check_alert_conditions(self):
        """Check for alert conditions."""
        current_time = datetime.now()
        
        # Check for high request rates
        recent_minute_requests = [
            req for req in self.recent_requests
            if self._is_within_last_minutes(req['timestamp'], 1)
        ]
        
        if len(recent_minute_requests) > 100:  # More than 100 requests in last minute
            self._trigger_alerts({
                'type': 'high_request_rate',
                'timestamp': current_time.isoformat(),
                'request_count': len(recent_minute_requests),
                'timeframe': '1 minute'
            })
        
        # Check for distributed attack patterns
        unique_ips = set(req['ip'] for req in recent_minute_requests)
        if len(unique_ips) > 50:  # More than 50 unique IPs in last minute
            self._trigger_alerts({
                'type': 'distributed_attack',
                'timestamp': current_time.isoformat(),
                'unique_ip_count': len(unique_ips),
                'timeframe': '1 minute'
            })
    
    def _is_within_last_minutes(self, timestamp_str: str, minutes: int) -> bool:
        """Check if timestamp is within the last N minutes."""
        try:
            from datetime import datetime
            timestamp = datetime.strptime(timestamp_str, '%d/%b/%Y:%H:%M:%S %z')
            current_time = datetime.now(timestamp.tzinfo)
            time_diff = (current_time - timestamp).total_seconds()
            return time_diff <= (minutes * 60)
        except:
            return False
    
    def _trigger_alerts(self, alert_data: Dict[str, Any]):
        """Trigger alert callbacks."""
        self.logger.warning(f"ALERT: {alert_data}")
        
        for callback in self.alert_callbacks:
            try:
                callback(alert_data)
            except Exception as e:
                self.logger.error(f"Error in alert callback: {e}")
    
    def start_monitoring(self):
        """Start real-time monitoring."""
        if self.is_monitoring:
            self.logger.warning("Monitoring is already active")
            return
        
        self.is_monitoring = True
        
        # Setup file watcher
        event_handler = LogFileHandler(self)
        self.observer = Observer()
        self.observer.schedule(event_handler, path='.', recursive=False)
        self.observer.start()
        
        # Start periodic analysis thread
        analysis_thread = threading.Thread(target=self._periodic_analysis, daemon=True)
        analysis_thread.start()
        
        self.logger.info("Real-time monitoring started")
        
        try:
            while self.is_monitoring:
                time.sleep(self.monitoring_interval)
        except KeyboardInterrupt:
            self.stop_monitoring()
    
    def stop_monitoring(self):
        """Stop real-time monitoring."""
        self.is_monitoring = False
        
        if self.observer:
            self.observer.stop()
            self.observer.join()
        
        self.logger.info("Real-time monitoring stopped")
    
    def _periodic_analysis(self):
        """Perform periodic analysis."""
        while self.is_monitoring:
            try:
                # Perform analysis every 5 minutes
                time.sleep(300)
                
                if not self.is_monitoring:
                    break
                
                # Get recent statistics
                current_time = datetime.now()
                recent_entries = list(self.recent_requests)
                
                if len(recent_entries) > 0:
                    analysis_data = {
                        'timestamp': current_time.isoformat(),
                        'total_requests': len(recent_entries),
                        'unique_ips': len(set(req['ip'] for req in recent_entries)),
                        'failed_logins': sum(1 for req in recent_entries if req.get('is_failed_login', False)),
                        'top_ips': dict(sorted(self.request_counts.items(), key=lambda x: x[1], reverse=True)[:10])
                    }
                    
                    self.analysis_cache[current_time] = analysis_data
                    
                    # Clean old cache entries
                    if len(self.analysis_cache) > 100:
                        oldest_time = min(self.analysis_cache.keys())
                        del self.analysis_cache[oldest_time]
                
            except Exception as e:
                self.logger.error(f"Error in periodic analysis: {e}")
    
    def get_real_time_stats(self) -> Dict[str, Any]:
        """Get current real-time statistics."""
        return {
            'is_monitoring': self.is_monitoring,
            'total_requests': sum(self.request_counts.values()),
            'unique_ips': len(self.request_counts),
            'failed_login_attempts': dict(self.failed_login_counts),
            'top_ips': dict(sorted(self.request_counts.items(), key=lambda x: x[1], reverse=True)[:10]),
            'recent_requests_count': len(self.recent_requests)
        }
    
    def get_analysis_history(self, hours: int = 24) -> List[Dict[str, Any]]:
        """Get analysis history."""
        cutoff_time = datetime.now().timestamp() - (hours * 3600)
        
        return [
            data for timestamp, data in self.analysis_cache.items()
            if timestamp.timestamp() > cutoff_time
        ]

# Console alert callback for demonstration
def console_alert_callback(alert_data: Dict[str, Any]):
    """Simple console alert callback."""
    print(f"\n🚨 SECURITY ALERT [{alert_data['timestamp']}]")
    
    if alert_data.get('type') == 'high_request_rate':
        print(f"High request rate detected: {alert_data['request_count']} requests in {alert_data['timeframe']}")
    elif alert_data.get('type') == 'distributed_attack':
        print(f"Distributed attack suspected: {alert_data['unique_ip_count']} unique IPs in {alert_data['timeframe']}")
    else:
        if alert_data.get('anomalies'):
            print(f"Anomalies detected: {len(alert_data['anomalies'])}")
        if alert_data.get('suspicious_ips'):
            print(f"Suspicious IPs: {list(alert_data['suspicious_ips'].keys())}")
    
    print("-" * 50)
