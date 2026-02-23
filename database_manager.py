import sqlite3
import json
import logging
from datetime import datetime
from typing import Dict, List, Any, Optional
from contextlib import contextmanager

class DatabaseManager:
    """Database manager for storing and retrieving log analysis results."""
    
    def __init__(self, db_config: Dict[str, Any]):
        self.db_path = db_config.get('path', 'log_analysis.db')
        self.db_type = db_config.get('type', 'sqlite')
        self.logger = logging.getLogger(__name__)
        self._initialize_database()
    
    def _initialize_database(self):
        """Initialize database tables."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            
            # Create log_entries table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS log_entries (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    ip_address TEXT NOT NULL,
                    method TEXT NOT NULL,
                    endpoint TEXT NOT NULL,
                    status_code INTEGER NOT NULL,
                    is_failed_login BOOLEAN DEFAULT FALSE,
                    extra_info TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            
            # Create analysis_results table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS analysis_results (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    analysis_timestamp TIMESTAMP NOT NULL,
                    total_requests INTEGER NOT NULL,
                    unique_ips INTEGER NOT NULL,
                    most_active_ip TEXT NOT NULL,
                    suspicious_ips TEXT,
                    threat_data TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            
            # Create ip_threat_scores table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS ip_threat_scores (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip_address TEXT NOT NULL,
                    threat_score REAL NOT NULL,
                    geolocation TEXT,
                    analysis_timestamp TIMESTAMP NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            
            # Create anomalies table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS anomalies (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    interval_seconds REAL NOT NULL,
                    z_score REAL NOT NULL,
                    severity TEXT NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            
            # Create indexes for better performance
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_log_entries_ip ON log_entries(ip_address)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_log_entries_timestamp ON log_entries(timestamp)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_ip_threat_scores_ip ON ip_threat_scores(ip_address)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_anomalies_timestamp ON anomalies(timestamp)')
            
            conn.commit()
            self.logger.info("Database initialized successfully")
    
    @contextmanager
    def get_connection(self):
        """Get database connection with proper error handling."""
        conn = None
        try:
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row
            yield conn
        except sqlite3.Error as e:
            self.logger.error(f"Database error: {e}")
            raise
        finally:
            if conn:
                conn.close()
    
    def store_log_entries(self, log_entries: List[Dict[str, Any]]):
        """Store log entries in database."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            
            for entry in log_entries:
                # Convert timestamp to standard format
                timestamp = self._normalize_timestamp(entry['timestamp'])
                
                cursor.execute('''
                    INSERT INTO log_entries 
                    (timestamp, ip_address, method, endpoint, status_code, is_failed_login, extra_info)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                ''', (
                    timestamp,
                    entry['ip'],
                    entry['method'],
                    entry['endpoint'],
                    entry['status_code'],
                    entry.get('is_failed_login', False),
                    entry.get('extra_info', '')
                ))
            
            conn.commit()
            self.logger.info(f"Stored {len(log_entries)} log entries")
    
    def _normalize_timestamp(self, timestamp: str) -> str:
        """Normalize timestamp to standard format."""
        try:
            # Try different timestamp formats
            formats = [
                '%d/%b/%Y:%H:%M:%S %z',  # Apache format
                '%Y-%m-%dT%H:%M:%SZ',       # ISO format
                '%Y-%m-%d %H:%M:%S',       # Simple format
                '%d/%b/%Y:%H:%M:%S %z',  # Apache with timezone
            ]
            
            for fmt in formats:
                try:
                    dt = datetime.strptime(timestamp, fmt)
                    return dt.strftime('%Y-%m-%d %H:%M:%S')
                except ValueError:
                    continue
            
            # If all formats fail, return current time
            return datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            
        except Exception:
            return datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    
    def store_analysis_results(self, analyzer, threat_detector, comprehensive_report: Dict[str, Any]):
        """Store analysis results in database."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            
            # Store analysis summary
            cursor.execute('''
                INSERT INTO analysis_results 
                (analysis_timestamp, total_requests, unique_ips, most_active_ip, suspicious_ips, threat_data)
                VALUES (?, ?, ?, ?, ?, ?)
            ''', (
                datetime.now().isoformat(),
                comprehensive_report['summary']['total_requests'],
                comprehensive_report['summary']['unique_ips'],
                comprehensive_report['summary']['most_active_ip'],
                json.dumps(comprehensive_report['suspicious_activity']['high_risk_ips']),
                json.dumps(comprehensive_report['threat_predictions'])
            ))
            
            # Store IP threat scores
            for ip, data in comprehensive_report['ip_threat_scores'].items():
                cursor.execute('''
                    INSERT INTO ip_threat_scores 
                    (ip_address, threat_score, geolocation, analysis_timestamp)
                    VALUES (?, ?, ?, ?)
                ''', (
                    ip,
                    data['threat_score'],
                    json.dumps(data['geolocation']),
                    datetime.now().isoformat()
                ))
            
            # Store anomalies
            anomalies = comprehensive_report.get('anomaly_detection', [])
            for anomaly in anomalies:
                severity = 'high' if anomaly['z_score'] > 3.5 else 'medium' if anomaly['z_score'] > 2.5 else 'low'
                cursor.execute('''
                    INSERT INTO anomalies 
                    (timestamp, interval_seconds, z_score, severity)
                    VALUES (?, ?, ?, ?)
                ''', (
                    anomaly['timestamp'],
                    float(anomaly['interval'].split()[0]),
                    anomaly['z_score'],
                    severity
                ))
            
            conn.commit()
            self.logger.info("Analysis results stored successfully")
    
    def get_ip_analysis(self, ip_address: str, limit: int = 100) -> List[Dict[str, Any]]:
        """Get analysis for specific IP address."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT * FROM log_entries 
                WHERE ip_address = ? 
                ORDER BY timestamp DESC 
                LIMIT ?
            ''', (ip_address, limit))
            
            return [dict(row) for row in cursor.fetchall()]
    
    def get_threat_history(self, hours: int = 24) -> List[Dict[str, Any]]:
        """Get threat scores from the last N hours."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT * FROM ip_threat_scores 
                WHERE created_at > datetime('now', '-{} hours')
                ORDER BY threat_score DESC
            '''.format(hours))
            
            return [dict(row) for row in cursor.fetchall()]
    
    def get_anomaly_summary(self, hours: int = 24) -> Dict[str, Any]:
        """Get anomaly summary for the last N hours."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT severity, COUNT(*) as count
                FROM anomalies 
                WHERE created_at > datetime('now', '-{} hours')
                GROUP BY severity
            '''.format(hours))
            
            severity_counts = {row['severity']: row['count'] for row in cursor.fetchall()}
            
            cursor.execute('''
                SELECT COUNT(*) as total
                FROM anomalies 
                WHERE created_at > datetime('now', '-{} hours')
            '''.format(hours))
            
            total_anomalies = cursor.fetchone()['total']
            
            return {
                'total_anomalies': total_anomalies,
                'severity_breakdown': severity_counts,
                'timeframe_hours': hours
            }
    
    def get_top_threat_ips(self, limit: int = 10) -> List[Dict[str, Any]]:
        """Get top threat IPs."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT ip_address, AVG(threat_score) as avg_threat_score, 
                       MAX(threat_score) as max_threat_score, COUNT(*) as analysis_count
                FROM ip_threat_scores 
                WHERE created_at > datetime('now', '-24 hours')
                GROUP BY ip_address 
                ORDER BY avg_threat_score DESC 
                LIMIT ?
            ''', (limit,))
            
            return [dict(row) for row in cursor.fetchall()]
    
    def get_request_timeline(self, hours: int = 24) -> List[Dict[str, Any]]:
        """Get request timeline for the last N hours."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            
            # Get all data without time filter for now
            cursor.execute('''
                SELECT strftime('%Y-%m-%d %H:00:00', timestamp) as hour_bucket,
                       COUNT(*) as request_count,
                       COUNT(DISTINCT ip_address) as unique_ips
                FROM log_entries 
                GROUP BY hour_bucket 
                ORDER BY hour_bucket
            ''')
            
            return [dict(row) for row in cursor.fetchall()]
    
    def cleanup_old_data(self, days: int = 30):
        """Clean up old data to prevent database bloat."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            
            tables = ['log_entries', 'analysis_results', 'ip_threat_scores', 'anomalies']
            
            for table in tables:
                cursor.execute(f'''
                    DELETE FROM {table} 
                    WHERE created_at < datetime('now', '-{days} days')
                ''')
            
            conn.commit()
            self.logger.info(f"Cleaned up data older than {days} days")
    
    def get_database_stats(self) -> Dict[str, Any]:
        """Get database statistics."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            
            stats = {}
            
            for table in ['log_entries', 'analysis_results', 'ip_threat_scores', 'anomalies']:
                cursor.execute(f'SELECT COUNT(*) as count FROM {table}')
                stats[f'{table}_count'] = cursor.fetchone()['count']
            
            # Get database size
            cursor.execute('SELECT page_count * page_size as size FROM pragma_page_count(), pragma_page_size()')
            stats['database_size_bytes'] = cursor.fetchone()['size']
            
            return stats
