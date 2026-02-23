#!/usr/bin/env python3
"""
Advanced Log Analyzer CLI
A comprehensive log analysis tool with threat detection and real-time monitoring.
"""

import argparse
import sys
import os
import logging
from pathlib import Path

from config_manager import ConfigManager
from loganalyzer import LogAnalyzer
from threat_detection import AdvancedThreatDetector
from visualization import SecurityVisualizer
from utils import generate_comprehensive_report
from database_manager import DatabaseManager
from real_time_monitor import RealTimeMonitor
from api_server import APIServer
from dashboard import SecurityDashboard

def setup_argument_parser():
    """Setup command line argument parser."""
    parser = argparse.ArgumentParser(
        description="Advanced Log Analyzer - Comprehensive security log analysis tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s analyze /var/log/apache2/access.log
  %(prog)s analyze /var/log/nginx/access.log --format nginx --output results/
  %(prog)s monitor /var/log/apache2/access.log --real-time
  %(prog)s dashboard --port 8080
  %(prog)s api --host 0.0.0.0 --port 5000
        """
    )
    
    subparsers = parser.add_subparsers(dest='command', help='Available commands')
    
    # Analyze command
    analyze_parser = subparsers.add_parser('analyze', help='Analyze log files')
    analyze_parser.add_argument('log_file', help='Path to log file to analyze')
    analyze_parser.add_argument('--format', '-f', choices=['apache_common', 'apache_combined', 'nginx', 'json', 'syslog'],
                               default='apache_combined', help='Log format (default: apache_combined)')
    analyze_parser.add_argument('--output', '-o', default='output/',
                               help='Output directory for results (default: output/)')
    analyze_parser.add_argument('--config', '-c', default='config.yaml',
                               help='Configuration file path (default: config.yaml)')
    analyze_parser.add_argument('--no-viz', action='store_true',
                               help='Skip visualization generation')
    analyze_parser.add_argument('--db', action='store_true',
                               help='Store results in database')
    
    # Monitor command
    monitor_parser = subparsers.add_parser('monitor', help='Monitor log files in real-time')
    monitor_parser.add_argument('log_file', help='Path to log file to monitor')
    monitor_parser.add_argument('--real-time', action='store_true',
                               help='Enable real-time monitoring')
    monitor_parser.add_argument('--alert-threshold', type=int, default=5,
                               help='Alert threshold for suspicious activity')
    
    # Dashboard command
    dashboard_parser = subparsers.add_parser('dashboard', help='Launch web dashboard')
    dashboard_parser.add_argument('--port', '-p', type=int, default=8050,
                                help='Dashboard port (default: 8050)')
    dashboard_parser.add_argument('--host', default='127.0.0.1',
                                help='Dashboard host (default: 127.0.0.1)')
    dashboard_parser.add_argument('--debug', action='store_true',
                                help='Enable debug mode')
    
    # API command
    api_parser = subparsers.add_parser('api', help='Start REST API server')
    api_parser.add_argument('--host', default='0.0.0.0',
                           help='API host (default: 0.0.0.0)')
    api_parser.add_argument('--port', '-p', type=int, default=5000,
                           help='API port (default: 5000)')
    api_parser.add_argument('--debug', action='store_true',
                           help='Enable debug mode')
    
    # Config command
    config_parser = subparsers.add_parser('config', help='Configuration management')
    config_parser.add_argument('--show', action='store_true',
                              help='Show current configuration')
    config_parser.add_argument('--validate', action='store_true',
                              help='Validate configuration file')
    
    # Global arguments
    parser.add_argument('--verbose', '-v', action='store_true',
                       help='Enable verbose logging')
    parser.add_argument('--version', action='version', version='%(prog)s 2.0.0')
    
    return parser

def handle_analyze(args, config_manager):
    """Handle analyze command."""
    logging.info(f"Starting analysis of {args.log_file}")
    
    # Create output directory
    os.makedirs(args.output, exist_ok=True)
    
    # Initialize analyzer
    analyzer = LogAnalyzer(args.log_file, log_format=args.format)
    analyzer.parse_log_file()
    
    # Generate basic report
    analyzer.generate_report()
    analyzer.save_results_to_csv(os.path.join(args.output, 'log_analysis_results.csv'))
    
    # Threat detection
    threat_detector = AdvancedThreatDetector(analyzer.log_entries)
    anomalies = threat_detector.ml_anomaly_detection()
    threat_predictions = threat_detector.predict_future_threats()
    
    # Generate comprehensive report
    comprehensive_report = generate_comprehensive_report(analyzer, threat_detector)
    
    # Store in database if requested
    if args.db:
        db_manager = DatabaseManager(config_manager.get_database_config())
        # Store log entries first
        db_manager.store_log_entries(analyzer.log_entries)
        # Store analysis results
        db_manager.store_analysis_results(analyzer, threat_detector, comprehensive_report)
        logging.info("Results stored in database")
    
    # Generate visualizations
    if not args.no_viz:
        visualizer = SecurityVisualizer(analyzer)
        visualizer.ip_request_distribution()
        visualizer.endpoint_access_heatmap()
        logging.info("Visualizations generated")
    
    logging.info(f"Analysis complete. Results saved to {args.output}")

def handle_monitor(args, config_manager):
    """Handle monitor command."""
    logging.info(f"Starting monitoring of {args.log_file}")
    
    if args.real_time:
        monitor = RealTimeMonitor(args.log_file, config_manager)
        monitor.start_monitoring()
    else:
        logging.error("Real-time monitoring not enabled. Use --real-time flag.")

def handle_dashboard(args, config_manager):
    """Handle dashboard command."""
    logging.info(f"Starting dashboard on {args.host}:{args.port}")
    
    dashboard = SecurityDashboard(config_manager)
    dashboard.run(host=args.host, port=args.port, debug=args.debug)

def handle_api(args, config_manager):
    """Handle API command."""
    logging.info(f"Starting API server on {args.host}:{args.port}")
    
    api_server = APIServer(config_manager)
    api_server.run(host=args.host, port=args.port, debug=args.debug)

def handle_config(args, config_manager):
    """Handle config command."""
    if args.show:
        import yaml
        print(yaml.dump(config_manager.config, default_flow_style=False))
    
    if args.validate:
        # Basic validation
        required_sections = ['app', 'database', 'threat_detection']
        missing = [section for section in required_sections 
                  if section not in config_manager.config]
        
        if missing:
            print(f"❌ Configuration validation failed. Missing sections: {missing}")
            sys.exit(1)
        else:
            print("✅ Configuration is valid")

def main():
    """Main CLI entry point."""
    parser = setup_argument_parser()
    args = parser.parse_args()
    
    if not args.command:
        parser.print_help()
        sys.exit(1)
    
    # Setup logging
    log_level = logging.DEBUG if args.verbose else logging.INFO
    logging.basicConfig(
        level=log_level,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )
    
    # Load configuration
    config_path = getattr(args, 'config', 'config.yaml')
    config_manager = ConfigManager(config_path)
    
    try:
        if args.command == 'analyze':
            handle_analyze(args, config_manager)
        elif args.command == 'monitor':
            handle_monitor(args, config_manager)
        elif args.command == 'dashboard':
            handle_dashboard(args, config_manager)
        elif args.command == 'api':
            handle_api(args, config_manager)
        elif args.command == 'config':
            handle_config(args, config_manager)
        else:
            parser.print_help()
            sys.exit(1)
            
    except KeyboardInterrupt:
        logging.info("Operation cancelled by user")
        sys.exit(0)
    except Exception as e:
        logging.error(f"Error: {e}")
        if args.verbose:
            import traceback
            traceback.print_exc()
        sys.exit(1)

if __name__ == '__main__':
    main()
