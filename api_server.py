from flask import Flask, request, jsonify
from flask_cors import CORS
import logging
from datetime import datetime, timedelta
from typing import Dict, Any, List
import json

from config_manager import ConfigManager
from database_manager import DatabaseManager
from loganalyzer import LogAnalyzer
from enhanced_threat_detection import EnhancedThreatDetector
from utils import generate_comprehensive_report

class APIServer:
    """REST API server for log analysis system."""
    
    def __init__(self, config_manager: ConfigManager):
        self.config_manager = config_manager
        self.db_manager = DatabaseManager(config_manager.get_database_config())
        self.logger = logging.getLogger(__name__)
        
        # Initialize Flask app
        self.app = Flask(__name__)
        
        # Enable CORS if configured
        api_config = config_manager.get_api_config()
        if api_config.get('cors_enabled', True):
            CORS(self.app)
        
        self.setup_routes()
    
    def setup_routes(self):
        """Setup API routes."""
        
        @self.app.route('/api/health', methods=['GET'])
        def health_check():
            """Health check endpoint."""
            return jsonify({
                'status': 'healthy',
                'timestamp': datetime.now().isoformat(),
                'version': '2.0.0'
            })
        
        @self.app.route('/api/analyze', methods=['POST'])
        def analyze_logs():
            """Analyze log file."""
            try:
                data = request.get_json()
                log_file_path = data.get('log_file_path')
                log_format = data.get('format', 'apache')
                
                if not log_file_path:
                    return jsonify({'error': 'log_file_path is required'}), 400
                
                # Perform analysis
                analyzer = LogAnalyzer(log_file_path, log_format=log_format)
                analyzer.parse_log_file()
                
                # Enhanced threat detection
                threat_detector = EnhancedThreatDetector(
                    analyzer.log_entries,
                    self.config_manager.get_threat_detection_config()
                )
                
                # Generate comprehensive report
                report = generate_comprehensive_report(analyzer, threat_detector)
                
                # Store in database
                self.db_manager.store_log_entries(analyzer.log_entries)
                self.db_manager.store_analysis_results(analyzer, threat_detector, report)
                
                return jsonify({
                    'status': 'success',
                    'report': report,
                    'timestamp': datetime.now().isoformat()
                })
                
            except Exception as e:
                self.logger.error(f"Error in analyze_logs: {e}")
                return jsonify({'error': str(e)}), 500
        
        @self.app.route('/api/stats', methods=['GET'])
        def get_stats():
            """Get system statistics."""
            try:
                hours = request.args.get('hours', 24, type=int)
                
                # Get database stats
                db_stats = self.db_manager.get_database_stats()
                
                # Get threat history
                threat_history = self.db_manager.get_threat_history(hours=hours)
                
                # Get anomaly summary
                anomaly_summary = self.db_manager.get_anomaly_summary(hours=hours)
                
                # Get request timeline
                request_timeline = self.db_manager.get_request_timeline(hours=hours)
                
                return jsonify({
                    'database_stats': db_stats,
                    'threat_history': threat_history,
                    'anomaly_summary': anomaly_summary,
                    'request_timeline': request_timeline,
                    'timestamp': datetime.now().isoformat()
                })
                
            except Exception as e:
                self.logger.error(f"Error in get_stats: {e}")
                return jsonify({'error': str(e)}), 500
        
        @self.app.route('/api/threats', methods=['GET'])
        def get_threats():
            """Get threat information."""
            try:
                limit = request.args.get('limit', 50, type=int)
                hours = request.args.get('hours', 24, type=int)
                
                # Get top threat IPs
                top_threats = self.db_manager.get_top_threat_ips(limit=limit)
                
                # Get threat history
                threat_history = self.db_manager.get_threat_history(hours=hours)
                
                # Get anomaly summary
                anomaly_summary = self.db_manager.get_anomaly_summary(hours=hours)
                
                return jsonify({
                    'top_threat_ips': top_threats,
                    'threat_history': threat_history,
                    'anomaly_summary': anomaly_summary,
                    'timestamp': datetime.now().isoformat()
                })
                
            except Exception as e:
                self.logger.error(f"Error in get_threats: {e}")
                return jsonify({'error': str(e)}), 500
        
        @self.app.route('/api/ip/<ip_address>', methods=['GET'])
        def get_ip_analysis(ip_address):
            """Get analysis for specific IP."""
            try:
                limit = request.args.get('limit', 100, type=int)
                
                # Get IP analysis from database
                ip_analysis = self.db_manager.get_ip_analysis(ip_address, limit)
                
                # Get threat scores for this IP
                threat_scores = [score for score in self.db_manager.get_threat_history(hours=24)
                                if score['ip_address'] == ip_address]
                
                return jsonify({
                    'ip_address': ip_address,
                    'analysis': ip_analysis,
                    'threat_scores': threat_scores,
                    'timestamp': datetime.now().isoformat()
                })
                
            except Exception as e:
                self.logger.error(f"Error in get_ip_analysis: {e}")
                return jsonify({'error': str(e)}), 500
        
        @self.app.route('/api/anomalies', methods=['GET'])
        def get_anomalies():
            """Get anomaly information."""
            try:
                hours = request.args.get('hours', 24, type=int)
                
                # Get anomaly summary
                anomaly_summary = self.db_manager.get_anomaly_summary(hours=hours)
                
                return jsonify({
                    'anomaly_summary': anomaly_summary,
                    'timestamp': datetime.now().isoformat()
                })
                
            except Exception as e:
                self.logger.error(f"Error in get_anomalies: {e}")
                return jsonify({'error': str(e)}), 500
        
        @self.app.route('/api/timeline', methods=['GET'])
        def get_timeline():
            """Get request timeline."""
            try:
                hours = request.args.get('hours', 24, type=int)
                
                # Get request timeline
                timeline = self.db_manager.get_request_timeline(hours=hours)
                
                return jsonify({
                    'timeline': timeline,
                    'timestamp': datetime.now().isoformat()
                })
                
            except Exception as e:
                self.logger.error(f"Error in get_timeline: {e}")
                return jsonify({'error': str(e)}), 500
        
        @self.app.route('/api/export', methods=['GET'])
        def export_data():
            """Export analysis data."""
            try:
                export_format = request.args.get('format', 'json')
                hours = request.args.get('hours', 24, type=int)
                
                # Get all relevant data
                stats = self.get_stats().get_json()
                threats = self.get_threats().get_json()
                anomalies = self.get_anomalies().get_json()
                timeline = self.get_timeline().get_json()
                
                export_data = {
                    'export_timestamp': datetime.now().isoformat(),
                    'timeframe_hours': hours,
                    'stats': stats,
                    'threats': threats,
                    'anomalies': anomalies,
                    'timeline': timeline
                }
                
                if export_format == 'json':
                    return jsonify(export_data)
                elif export_format == 'csv':
                    # Convert to CSV format (simplified)
                    import csv
                    import io
                    
                    output = io.StringIO()
                    writer = csv.writer(output)
                    
                    # Write headers
                    writer.writerow(['Metric', 'Value'])
                    
                    # Write basic stats
                    db_stats = export_data['stats']['database_stats']
                    for key, value in db_stats.items():
                        writer.writerow([key, value])
                    
                    # Return as file download
                    response = self.app.response_class(
                        output.getvalue(),
                        mimetype='text/csv',
                        headers={'Content-Disposition': 'attachment; filename=security_analysis.csv'}
                    )
                    return response
                else:
                    return jsonify({'error': 'Unsupported export format'}), 400
                
            except Exception as e:
                self.logger.error(f"Error in export_data: {e}")
                return jsonify({'error': str(e)}), 500
        
        @self.app.route('/api/config', methods=['GET'])
        def get_config():
            """Get current configuration."""
            try:
                # Return non-sensitive configuration
                safe_config = {
                    'app': self.config_manager.get('app', {}),
                    'threat_detection': self.config_manager.get_threat_detection_config(),
                    'dashboard': self.config_manager.get_dashboard_config(),
                    'api': self.config_manager.get_api_config()
                }
                
                return jsonify({
                    'config': safe_config,
                    'timestamp': datetime.now().isoformat()
                })
                
            except Exception as e:
                self.logger.error(f"Error in get_config: {e}")
                return jsonify({'error': str(e)}), 500
        
        @self.app.route('/api/search', methods=['POST'])
        def search_logs():
            """Search log entries."""
            try:
                data = request.get_json()
                query = data.get('query', '')
                filters = data.get('filters', {})
                limit = data.get('limit', 100)
                
                # This would implement advanced search functionality
                # For now, return a placeholder response
                return jsonify({
                    'message': 'Search functionality not yet implemented',
                    'query': query,
                    'filters': filters,
                    'limit': limit
                })
                
            except Exception as e:
                self.logger.error(f"Error in search_logs: {e}")
                return jsonify({'error': str(e)}), 500
        
        @self.app.route('/api/alerts', methods=['GET'])
        def get_alerts():
            """Get recent alerts."""
            try:
                hours = request.args.get('hours', 24, type=int)
                severity = request.args.get('severity', 'all')
                
                # This would get alerts from the monitoring system
                # For now, return placeholder data
                alerts = [
                    {
                        'id': 1,
                        'timestamp': datetime.now().isoformat(),
                        'type': 'high_request_rate',
                        'severity': 'medium',
                        'message': 'High request rate detected',
                        'ip_address': '192.168.1.100'
                    }
                ]
                
                return jsonify({
                    'alerts': alerts,
                    'timestamp': datetime.now().isoformat()
                })
                
            except Exception as e:
                self.logger.error(f"Error in get_alerts: {e}")
                return jsonify({'error': str(e)}), 500
        
        @self.app.route('/api/database/cleanup', methods=['POST'])
        def cleanup_database():
            """Clean up old database entries."""
            try:
                data = request.get_json()
                days = data.get('days', 30)
                
                self.db_manager.cleanup_old_data(days=days)
                
                return jsonify({
                    'message': f'Database cleanup completed. Removed data older than {days} days.',
                    'timestamp': datetime.now().isoformat()
                })
                
            except Exception as e:
                self.logger.error(f"Error in cleanup_database: {e}")
                return jsonify({'error': str(e)}), 500
        
        # Error handlers
        @self.app.errorhandler(404)
        def not_found(error):
            return jsonify({'error': 'Endpoint not found'}), 404
        
        @self.app.errorhandler(500)
        def internal_error(error):
            return jsonify({'error': 'Internal server error'}), 500
        
        @self.app.errorhandler(400)
        def bad_request(error):
            return jsonify({'error': 'Bad request'}), 400
    
    def run(self, host='0.0.0.0', port=5000, debug=False):
        """Run the API server."""
        self.logger.info(f"Starting API server on {host}:{port}")
        self.app.run(host=host, port=port, debug=debug)

# Standalone function for easy access
def create_api_server(config_manager: ConfigManager) -> APIServer:
    """Create and return API server instance."""
    return APIServer(config_manager)
