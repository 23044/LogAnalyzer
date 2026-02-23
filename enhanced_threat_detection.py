import numpy as np
import pandas as pd
from datetime import datetime, timedelta
from collections import Counter, defaultdict
from typing import Dict, List, Any, Tuple
import logging

from sklearn.ensemble import IsolationForest
from sklearn.svm import OneClassSVM
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import StandardScaler
from sklearn.feature_extraction.text import TfidfVectorizer
from scipy import stats

class EnhancedThreatDetector:
    """Enhanced threat detection with multiple ML algorithms."""
    
    def __init__(self, log_entries: List[Dict[str, Any]], config: Dict[str, Any] = None):
        self.log_entries = log_entries
        self.config = config or {}
        self.logger = logging.getLogger(__name__)
        
        # ML models
        self.models = {
            'isolation_forest': None,
            'one_class_svm': None,
            'local_outlier_factor': None
        }
        
        # Feature cache
        self.features_df = None
        self.scaler = StandardScaler()
        
        # Threat patterns
        self.attack_patterns = self._identify_attack_patterns()
        self.baseline_stats = self._calculate_baseline_stats()
        
        self._initialize_models()
    
    def _initialize_models(self):
        """Initialize ML models with configuration."""
        model_config = self.config.get('ml_algorithms', {})
        
        if 'isolation_forest' in model_config:
            self.models['isolation_forest'] = IsolationForest(
                contamination=0.1,
                random_state=42,
                n_estimators=100
            )
        
        if 'one_class_svm' in model_config:
            self.models['one_class_svm'] = OneClassSVM(
                kernel='rbf',
                gamma='scale',
                nu=0.1
            )
        
        if 'local_outlier_factor' in model_config:
            self.models['local_outlier_factor'] = LocalOutlierFactor(
                n_neighbors=20,
                contamination=0.1
            )
    
    def _extract_features(self) -> pd.DataFrame:
        """Extract features from log entries for ML analysis."""
        if self.features_df is not None:
            return self.features_df
        
        features = []
        
        for i, entry in enumerate(self.log_entries):
            # Temporal features
            timestamp = datetime.strptime(entry['timestamp'], '%d/%b/%Y:%H:%M:%S %z')
            hour = timestamp.hour
            day_of_week = timestamp.weekday()
            
            # IP-based features
            ip = entry['ip']
            ip_requests = sum(1 for e in self.log_entries if e['ip'] == ip)
            unique_endpoints = len(set(e['endpoint'] for e in self.log_entries if e['ip'] == ip))
            
            # Request pattern features
            endpoint_length = len(entry['endpoint'])
            is_admin_endpoint = 1 if any(admin in entry['endpoint'].lower() 
                                        for admin in ['admin', 'login', 'dashboard', 'api']) else 0
            
            # Status code features
            status_code = int(entry['status_code'])
            is_error = 1 if status_code >= 400 else 0
            is_server_error = 1 if status_code >= 500 else 0
            
            # Failed login features
            failed_login_count = sum(1 for e in self.log_entries 
                                   if e['ip'] == ip and e.get('is_failed_login', False))
            
            # Time-based features
            if i > 0:
                prev_timestamp = datetime.strptime(self.log_entries[i-1]['timestamp'], 
                                                 '%d/%b/%Y:%H:%M:%S %z')
                time_diff = (timestamp - prev_timestamp).total_seconds()
            else:
                time_diff = 0
            
            features.append({
                'hour': hour,
                'day_of_week': day_of_week,
                'ip_requests': ip_requests,
                'unique_endpoints': unique_endpoints,
                'endpoint_length': endpoint_length,
                'is_admin_endpoint': is_admin_endpoint,
                'status_code': status_code,
                'is_error': is_error,
                'is_server_error': is_server_error,
                'failed_login_count': failed_login_count,
                'time_diff': time_diff,
                'ip_numeric': self._ip_to_numeric(ip)
            })
        
        self.features_df = pd.DataFrame(features)
        return self.features_df
    
    def _ip_to_numeric(self, ip: str) -> int:
        """Convert IP address to numeric representation."""
        try:
            parts = ip.split('.')
            return (int(parts[0]) << 24) + (int(parts[1]) << 16) + \
                   (int(parts[2]) << 8) + int(parts[3])
        except:
            return 0
    
    def _identify_attack_patterns(self) -> Dict[str, List[str]]:
        """Identify common attack patterns in logs."""
        patterns = {
            'sql_injection': [
                'union select', 'or 1=1', 'drop table', 'insert into',
                'delete from', 'update set', '--', '/*', '*/'
            ],
            'xss': [
                '<script>', 'javascript:', 'onerror=', 'onload=',
                'alert(', 'document.cookie', '<img', '<iframe'
            ],
            'path_traversal': [
                '../', '..\\', '%2e%2e%2f', '%2e%2e\\', 'etc/passwd',
                'windows/system32', 'boot.ini'
            ],
            'command_injection': [
                ';', '|', '&', '&&', '||', '`', '$(', 'nc ', 'wget ',
                'curl ', 'ping ', 'whoami'
            ],
            'brute_force': [
                'admin', 'administrator', 'root', 'test', 'guest',
                'password', '123456', 'qwerty'
            ]
        }
        
        return patterns
    
    def _calculate_baseline_stats(self) -> Dict[str, float]:
        """Calculate baseline statistics for anomaly detection."""
        if not self.log_entries:
            return {}
        
        # Request rate baseline
        timestamps = [datetime.strptime(entry['timestamp'], '%d/%b/%Y:%H:%M:%S %z') 
                     for entry in self.log_entries]
        timestamps.sort()
        
        if len(timestamps) > 1:
            intervals = [(timestamps[i+1] - timestamps[i]).total_seconds() 
                        for i in range(len(timestamps)-1)]
            baseline_stats = {
                'avg_request_interval': np.mean(intervals),
                'std_request_interval': np.std(intervals),
                'min_request_interval': np.min(intervals),
                'max_request_interval': np.max(intervals)
            }
        else:
            baseline_stats = {
                'avg_request_interval': 1.0,
                'std_request_interval': 0.5,
                'min_request_interval': 0.1,
                'max_request_interval': 10.0
            }
        
        # IP distribution baseline
        ip_counts = Counter(entry['ip'] for entry in self.log_entries)
        baseline_stats.update({
            'unique_ips': len(ip_counts),
            'avg_requests_per_ip': np.mean(list(ip_counts.values())),
            'std_requests_per_ip': np.std(list(ip_counts.values()))
        })
        
        return baseline_stats
    
    def detect_signature_based_threats(self) -> List[Dict[str, Any]]:
        """Detect threats using signature-based patterns."""
        threats = []
        
        for entry in self.log_entries:
            threat_indicators = []
            
            # Check against attack patterns
            for threat_type, patterns in self.attack_patterns.items():
                for pattern in patterns:
                    if pattern.lower() in entry.get('extra_info', '').lower() or \
                       pattern.lower() in entry['endpoint'].lower():
                        threat_indicators.append({
                            'type': threat_type,
                            'pattern': pattern,
                            'confidence': 0.8
                        })
            
            # Check for suspicious user agents
            user_agent = entry.get('user_agent', '').lower()
            suspicious_agents = ['sqlmap', 'nikto', 'nmap', 'burp', 'metasploit']
            for agent in suspicious_agents:
                if agent in user_agent:
                    threat_indicators.append({
                        'type': 'scanner',
                        'pattern': agent,
                        'confidence': 0.9
                    })
            
            if threat_indicators:
                threats.append({
                    'timestamp': entry['timestamp'],
                    'ip': entry['ip'],
                    'endpoint': entry['endpoint'],
                    'threat_indicators': threat_indicators,
                    'overall_confidence': max(t['confidence'] for t in threat_indicators)
                })
        
        return threats
    
    def detect_ml_anomalies(self) -> Dict[str, List[Dict[str, Any]]]:
        """Detect anomalies using multiple ML algorithms."""
        features_df = self._extract_features()
        
        if len(features_df) < 10:
            return {'error': 'Insufficient data for ML analysis'}
        
        # Prepare features
        numeric_features = features_df.select_dtypes(include=[np.number])
        scaled_features = self.scaler.fit_transform(numeric_features)
        
        results = {}
        
        for model_name, model in self.models.items():
            if model is None:
                continue
            
            try:
                if model_name == 'local_outlier_factor':
                    # LOF requires fit_predict
                    predictions = model.fit_predict(scaled_features)
                    scores = model.negative_outlier_factor_
                else:
                    # Other models can be fitted first
                    model.fit(scaled_features)
                    predictions = model.predict(scaled_features)
                    scores = model.decision_function(scaled_features)
                
                # Identify anomalies
                anomaly_indices = np.where(predictions == -1)[0]
                
                anomalies = []
                for idx in anomaly_indices:
                    entry = self.log_entries[idx]
                    anomalies.append({
                        'timestamp': entry['timestamp'],
                        'ip': entry['ip'],
                        'endpoint': entry['endpoint'],
                        'anomaly_score': float(scores[idx]),
                        'model': model_name,
                        'features': dict(features_df.iloc[idx])
                    })
                
                results[model_name] = sorted(anomalies, 
                                           key=lambda x: x['anomaly_score'], 
                                           reverse=True)[:20]  # Top 20 anomalies
                
            except Exception as e:
                self.logger.error(f"Error in {model_name} analysis: {e}")
                results[model_name] = {'error': str(e)}
        
        return results
    
    def detect_behavioral_anomalies(self) -> List[Dict[str, Any]]:
        """Detect behavioral anomalies based on statistical analysis."""
        anomalies = []
        
        # Group by IP for behavioral analysis
        ip_behaviors = defaultdict(list)
        for entry in self.log_entries:
            ip_behaviors[entry['ip']].append(entry)
        
        for ip, entries in ip_behaviors.items():
            if len(entries) < 5:  # Skip IPs with too few entries
                continue
            
            # Analyze request patterns
            timestamps = [datetime.strptime(e['timestamp'], '%d/%b/%Y:%H:%M:%S %z') 
                         for e in entries]
            timestamps.sort()
            
            # Calculate request intervals
            intervals = [(timestamps[i+1] - timestamps[i]).total_seconds() 
                        for i in range(len(timestamps)-1)]
            
            # Detect rapid requests (potential DoS)
            if intervals:
                avg_interval = np.mean(intervals)
                if avg_interval < 0.1:  # Less than 100ms between requests
                    anomalies.append({
                        'type': 'rapid_requests',
                        'ip': ip,
                        'avg_interval': avg_interval,
                        'request_count': len(entries),
                        'confidence': min(0.9, 0.1 / avg_interval if avg_interval > 0 else 0.9)
                    })
            
            # Detect endpoint diversity (potential reconnaissance)
            unique_endpoints = len(set(e['endpoint'] for e in entries))
            if unique_endpoints > len(entries) * 0.8:  # High endpoint diversity
                anomalies.append({
                    'type': 'endpoint_diversity',
                    'ip': ip,
                    'unique_endpoints': unique_endpoints,
                    'total_requests': len(entries),
                    'confidence': min(0.8, unique_endpoints / len(entries))
                })
            
            # Detect failed login patterns
            failed_logins = sum(1 for e in entries if e.get('is_failed_login', False))
            if failed_logins > 5:
                anomalies.append({
                    'type': 'brute_force',
                    'ip': ip,
                    'failed_logins': failed_logins,
                    'total_requests': len(entries),
                    'confidence': min(0.9, failed_logins / 10)
                })
        
        return sorted(anomalies, key=lambda x: x['confidence'], reverse=True)
    
    def calculate_comprehensive_threat_score(self, ip: str) -> Dict[str, Any]:
        """Calculate comprehensive threat score for an IP."""
        ip_entries = [e for e in self.log_entries if e['ip'] == ip]
        
        if not ip_entries:
            return {'threat_score': 0, 'components': {}}
        
        components = {}
        
        # Failed login component
        failed_logins = sum(1 for e in ip_entries if e.get('is_failed_login', False))
        components['failed_logins'] = min(failed_logins * 10, 40)
        
        # Request volume component
        request_volume = len(ip_entries)
        components['request_volume'] = min(request_volume * 0.5, 20)
        
        # Endpoint diversity component
        unique_endpoints = len(set(e['endpoint'] for e in ip_entries))
        components['endpoint_diversity'] = min(unique_endpoints * 3, 20)
        
        # Time concentration component
        if len(ip_entries) > 1:
            timestamps = [datetime.strptime(e['timestamp'], '%d/%b/%Y:%H:%M:%S %z') 
                         for e in ip_entries]
            time_span = (max(timestamps) - min(timestamps)).total_seconds()
            components['time_concentration'] = max(0, 20 - time_span / 60)  # Penalty for spread out requests
        else:
            components['time_concentration'] = 0
        
        # Error rate component
        error_count = sum(1 for e in ip_entries if int(e['status_code']) >= 400)
        components['error_rate'] = min((error_count / len(ip_entries)) * 20, 20)
        
        # Calculate weighted total
        weights = self.config.get('threat_weights', {
            'login_attempts': 0.4,
            'unique_endpoints': 0.3,
            'request_volume': 0.2,
            'time_concentration': 0.1
        })
        
        total_score = (
            components['failed_logins'] * weights.get('login_attempts', 0.4) +
            components['endpoint_diversity'] * weights.get('unique_endpoints', 0.3) +
            components['request_volume'] * weights.get('request_volume', 0.2) +
            components['time_concentration'] * weights.get('time_concentration', 0.1)
        )
        
        return {
            'threat_score': min(total_score, 100),
            'components': components,
            'risk_level': self._get_risk_level(total_score)
        }
    
    def _get_risk_level(self, score: float) -> str:
        """Get risk level based on threat score."""
        if score >= 80:
            return 'critical'
        elif score >= 60:
            return 'high'
        elif score >= 40:
            return 'medium'
        elif score >= 20:
            return 'low'
        else:
            return 'info'
    
    def generate_threat_report(self) -> Dict[str, Any]:
        """Generate comprehensive threat report."""
        return {
            'timestamp': datetime.now().isoformat(),
            'signature_based_threats': self.detect_signature_based_threats(),
            'ml_anomalies': self.detect_ml_anomalies(),
            'behavioral_anomalies': self.detect_behavioral_anomalies(),
            'baseline_stats': self.baseline_stats,
            'attack_patterns_detected': self._get_detected_attack_patterns(),
            'top_threat_ips': self._get_top_threat_ips()
        }
    
    def _get_detected_attack_patterns(self) -> Dict[str, int]:
        """Get count of detected attack patterns."""
        signature_threats = self.detect_signature_based_threats()
        pattern_counts = defaultdict(int)
        
        for threat in signature_threats:
            for indicator in threat['threat_indicators']:
                pattern_counts[indicator['type']] += 1
        
        return dict(pattern_counts)
    
    def _get_top_threat_ips(self, limit: int = 10) -> List[Dict[str, Any]]:
        """Get top threat IPs based on comprehensive scoring."""
        unique_ips = set(entry['ip'] for entry in self.log_entries)
        ip_scores = []
        
        for ip in unique_ips:
            score_data = self.calculate_comprehensive_threat_score(ip)
            ip_scores.append({
                'ip': ip,
                'threat_score': score_data['threat_score'],
                'risk_level': score_data['risk_level'],
                'components': score_data['components']
            })
        
        return sorted(ip_scores, key=lambda x: x['threat_score'], reverse=True)[:limit]
