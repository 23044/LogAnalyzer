#!/usr/bin/env python3
"""
Basic test suite for Advanced Log Analyzer
"""

import unittest
import tempfile
import os
import json
from datetime import datetime
from unittest.mock import patch, MagicMock

# Import modules to test
from config_manager import ConfigManager
from enhanced_log_parser import EnhancedLogAnalyzer, ApacheCombinedParser
from enhanced_threat_detection import EnhancedThreatDetector
from database_manager import DatabaseManager

class TestConfigManager(unittest.TestCase):
    """Test configuration management."""
    
    def setUp(self):
        self.test_config = {
            'app': {'name': 'Test App', 'debug': True},
            'database': {'path': 'test.db'},
            'threat_detection': {'thresholds': {'failed_login_threshold': 5}}
        }
    
    def test_config_loading(self):
        """Test configuration loading."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.yaml', delete=False) as f:
            import yaml
            yaml.dump(self.test_config, f)
            config_path = f.name
        
        try:
            config_manager = ConfigManager(config_path)
            self.assertEqual(config_manager.get('app.name'), 'Test App')
            self.assertTrue(config_manager.get('app.debug'))
        finally:
            os.unlink(config_path)
    
    def test_config_defaults(self):
        """Test default configuration."""
        config_manager = ConfigManager('nonexistent.yaml')
        self.assertIsNotNone(config_manager.get('app.name'))
    
    def test_nested_config_access(self):
        """Test nested configuration access."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.yaml', delete=False) as f:
            import yaml
            yaml.dump(self.test_config, f)
            config_path = f.name
        
        try:
            config_manager = ConfigManager(config_path)
            self.assertEqual(config_manager.get('database.path'), 'test.db')
            self.assertEqual(config_manager.get('threat_detection.thresholds.failed_login_threshold'), 5)
        finally:
            os.unlink(config_path)

class TestLogParsers(unittest.TestCase):
    """Test log parsing functionality."""
    
    def test_apache_combined_parser(self):
        """Test Apache Combined log format parser."""
        parser = ApacheCombinedParser()
        
        # Valid log line
        log_line = '192.168.1.1 - - [03/Dec/2024:10:12:34 +0000] "GET /home HTTP/1.1" 200 512 "https://example.com" "Mozilla/5.0"'
        result = parser.parse_line(log_line)
        
        self.assertIsNotNone(result)
        self.assertEqual(result['ip'], '192.168.1.1')
        self.assertEqual(result['method'], 'GET')
        self.assertEqual(result['endpoint'], '/home')
        self.assertEqual(result['status_code'], 200)
        self.assertEqual(result['size'], 512)
    
    def test_apache_combined_failed_login(self):
        """Test failed login detection."""
        parser = ApacheCombinedParser()
        
        # Failed login log line
        log_line = '192.168.1.1 - - [03/Dec/2024:10:12:34 +0000] "POST /login HTTP/1.1" 401 128 "https://example.com" "Mozilla/5.0"'
        result = parser.parse_line(log_line)
        
        self.assertIsNotNone(result)
        self.assertTrue(result['is_failed_login'])
    
    def test_invalid_log_line(self):
        """Test parsing invalid log line."""
        parser = ApacheCombinedParser()
        
        # Invalid log line
        log_line = 'invalid log line'
        result = parser.parse_line(log_line)
        
        self.assertIsNone(result)
    
    def test_enhanced_log_analyzer(self):
        """Test enhanced log analyzer."""
        analyzer = EnhancedLogAnalyzer()
        
        # Test format detection
        sample_lines = [
            '192.168.1.1 - - [03/Dec/2024:10:12:34 +0000] "GET /home HTTP/1.1" 200 512 "-" "Mozilla/5.0"',
            '192.168.1.2 - - [03/Dec/2024:10:12:35 +0000] "POST /login HTTP/1.1" 401 128 "-" "Mozilla/5.0"'
        ]
        
        detected_format = analyzer.detect_format(sample_lines)
        self.assertIn(detected_format, analyzer.get_supported_formats())
    
    def test_json_log_parser(self):
        """Test JSON log format parser."""
        from enhanced_log_parser import JSONLogParser
        
        parser = JSONLogParser()
        
        # Valid JSON log line
        log_data = {
            "timestamp": "2024-12-03T10:12:34Z",
            "client_ip": "192.168.1.1",
            "method": "GET",
            "path": "/home",
            "status_code": 200,
            "user_agent": "Mozilla/5.0"
        }
        
        result = parser.parse_line(json.dumps(log_data))
        
        self.assertIsNotNone(result)
        self.assertEqual(result['ip'], '192.168.1.1')
        self.assertEqual(result['method'], 'GET')
        self.assertEqual(result['endpoint'], '/home')
        self.assertEqual(result['status_code'], 200)

class TestThreatDetection(unittest.TestCase):
    """Test threat detection functionality."""
    
    def setUp(self):
        """Setup test data."""
        self.sample_log_entries = [
            {
                'ip': '192.168.1.1',
                'timestamp': '03/Dec/2024:10:12:34 +0000',
                'method': 'GET',
                'endpoint': '/home',
                'status_code': 200,
                'is_failed_login': False
            },
            {
                'ip': '192.168.1.100',
                'timestamp': '03/Dec/2024:10:12:35 +0000',
                'method': 'POST',
                'endpoint': '/login',
                'status_code': 401,
                'is_failed_login': True
            },
            {
                'ip': '192.168.1.100',
                'timestamp': '03/Dec/2024:10:12:36 +0000',
                'method': 'POST',
                'endpoint': '/login',
                'status_code': 401,
                'is_failed_login': True
            }
        ]
    
    def test_threat_score_calculation(self):
        """Test threat score calculation."""
        detector = EnhancedThreatDetector(self.sample_log_entries)
        
        # Test normal IP
        normal_score = detector.calculate_comprehensive_threat_score('192.168.1.1')
        self.assertLess(normal_score['threat_score'], 50)
        
        # Test suspicious IP
        suspicious_score = detector.calculate_comprehensive_threat_score('192.168.1.100')
        self.assertGreater(suspicious_score['threat_score'], normal_score['threat_score'])
    
    def test_signature_based_detection(self):
        """Test signature-based threat detection."""
        # Create entries with attack patterns
        attack_entries = [
            {
                'ip': '192.168.1.200',
                'timestamp': '03/Dec/2024:10:12:34 +0000',
                'method': 'GET',
                'endpoint': '/search?q=' + "' OR '1'='1",
                'status_code': 200,
                'is_failed_login': False,
                'extra_info': "SQL injection attempt"
            }
        ]
        
        detector = EnhancedThreatDetector(attack_entries)
        threats = detector.detect_signature_based_threats()
        
        self.assertGreater(len(threats), 0)
    
    def test_behavioral_anomaly_detection(self):
        """Test behavioral anomaly detection."""
        detector = EnhancedThreatDetector(self.sample_log_entries)
        anomalies = detector.detect_behavioral_anomalies()
        
        # Should detect the failed login pattern
        self.assertGreater(len(anomalies), 0)

class TestDatabaseManager(unittest.TestCase):
    """Test database management functionality."""
    
    def setUp(self):
        """Setup test database."""
        self.test_db_config = {'path': ':memory:', 'type': 'sqlite'}
        self.db_manager = DatabaseManager(self.test_db_config)
    
    def test_database_initialization(self):
        """Test database initialization."""
        # Database should be initialized without errors
        stats = self.db_manager.get_database_stats()
        self.assertIsInstance(stats, dict)
    
    def test_store_log_entries(self):
        """Test storing log entries."""
        test_entries = [
            {
                'timestamp': '2024-12-03T10:12:34Z',
                'ip': '192.168.1.1',
                'method': 'GET',
                'endpoint': '/home',
                'status_code': 200,
                'is_failed_login': False,
                'extra_info': ''
            }
        ]
        
        self.db_manager.store_log_entries(test_entries)
        
        # Verify storage
        ip_analysis = self.db_manager.get_ip_analysis('192.168.1.1')
        self.assertGreater(len(ip_analysis), 0)
    
    def test_threat_history(self):
        """Test threat history retrieval."""
        threat_history = self.db_manager.get_threat_history(hours=24)
        self.assertIsInstance(threat_history, list)
    
    def test_anomaly_summary(self):
        """Test anomaly summary."""
        summary = self.db_manager.get_anomaly_summary(hours=24)
        self.assertIsInstance(summary, dict)
        self.assertIn('total_anomalies', summary)

class TestIntegration(unittest.TestCase):
    """Integration tests."""
    
    def test_end_to_end_analysis(self):
        """Test complete analysis workflow."""
        # Create temporary log file
        with tempfile.NamedTemporaryFile(mode='w', suffix='.log', delete=False) as f:
            log_lines = [
                '192.168.1.1 - - [03/Dec/2024:10:12:34 +0000] "GET /home HTTP/1.1" 200 512 "-" "Mozilla/5.0"',
                '192.168.1.100 - - [03/Dec/2024:10:12:35 +0000] "POST /login HTTP/1.1" 401 128 "-" "Mozilla/5.0"',
                '192.168.1.100 - - [03/Dec/2024:10:12:36 +0000] "POST /login HTTP/1.1" 401 128 "-" "Mozilla/5.0"',
                '192.168.1.100 - - [03/Dec/2024:10:12:37 +0000] "POST /login HTTP/1.1" 401 128 "-" "Mozilla/5.0"'
            ]
            f.write('\n'.join(log_lines))
            log_file_path = f.name
        
        try:
            # Parse log file
            analyzer = EnhancedLogAnalyzer()
            entries = analyzer.parse_log_file(log_file_path)
            
            self.assertGreater(len(entries), 0)
            
            # Threat detection
            detector = EnhancedThreatDetector(entries)
            threat_report = detector.generate_threat_report()
            
            self.assertIn('signature_based_threats', threat_report)
            self.assertIn('ml_anomalies', threat_report)
            
            # Database storage
            db_config = {'path': ':memory:', 'type': 'sqlite'}
            db_manager = DatabaseManager(db_config)
            db_manager.store_log_entries(entries)
            
            # Verify storage
            stats = db_manager.get_database_stats()
            self.assertGreater(stats['log_entries_count'], 0)
            
        finally:
            os.unlink(log_file_path)

def run_tests():
    """Run all tests."""
    print("🧪 Running Advanced Log Analyzer Tests")
    print("=" * 50)
    
    # Create test suite
    test_classes = [
        TestConfigManager,
        TestLogParsers,
        TestThreatDetection,
        TestDatabaseManager,
        TestIntegration
    ]
    
    suite = unittest.TestSuite()
    
    for test_class in test_classes:
        tests = unittest.TestLoader().loadTestsFromTestCase(test_class)
        suite.addTests(tests)
    
    # Run tests
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    
    # Print summary
    print("\n" + "=" * 50)
    print(f"Tests run: {result.testsRun}")
    print(f"Failures: {len(result.failures)}")
    print(f"Errors: {len(result.errors)}")
    
    if result.failures:
        print("\n❌ Failures:")
        for test, traceback in result.failures:
            print(f"  - {test}: {traceback}")
    
    if result.errors:
        print("\n💥 Errors:")
        for test, traceback in result.errors:
            print(f"  - {test}: {traceback}")
    
    if result.wasSuccessful():
        print("\n✅ All tests passed!")
        return True
    else:
        print("\n❌ Some tests failed!")
        return False

if __name__ == '__main__':
    success = run_tests()
    exit(0 if success else 1)
