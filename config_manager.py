import yaml
import os
import logging
from typing import Dict, Any

class ConfigManager:
    """Configuration manager for the log analyzer application."""
    
    def __init__(self, config_path: str = "config.yaml"):
        self.config_path = config_path
        self.config = self._load_config()
        self._setup_logging()
    
    def _load_config(self) -> Dict[str, Any]:
        """Load configuration from YAML file."""
        try:
            if os.path.exists(self.config_path):
                with open(self.config_path, 'r') as file:
                    return yaml.safe_load(file)
            else:
                logging.warning(f"Config file {self.config_path} not found. Using defaults.")
                return self._get_default_config()
        except Exception as e:
            logging.error(f"Error loading config: {e}")
            return self._get_default_config()
    
    def _get_default_config(self) -> Dict[str, Any]:
        """Get default configuration."""
        return {
            'app': {'name': 'Advanced Log Analyzer', 'debug': False},
            'database': {'type': 'sqlite', 'path': 'log_analysis.db'},
            'threat_detection': {
                'thresholds': {'failed_login_threshold': 3, 'anomaly_z_score': 2.5}
            },
            'logging': {'level': 'INFO', 'file': 'log_analyzer.log'}
        }
    
    def _setup_logging(self):
        """Setup logging based on configuration."""
        log_config = self.config.get('logging', {})
        log_level = getattr(logging, log_config.get('level', 'INFO'))
        log_file = log_config.get('file', 'log_analyzer.log')
        
        logging.basicConfig(
            level=log_level,
            format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
            handlers=[
                logging.FileHandler(log_file),
                logging.StreamHandler()
            ]
        )
    
    def get(self, key: str, default=None):
        """Get configuration value by key (supports dot notation)."""
        keys = key.split('.')
        value = self.config
        
        for k in keys:
            if isinstance(value, dict) and k in value:
                value = value[k]
            else:
                return default
        
        return value
    
    def get_database_config(self) -> Dict[str, Any]:
        """Get database configuration."""
        return self.config.get('database', {})
    
    def get_threat_detection_config(self) -> Dict[str, Any]:
        """Get threat detection configuration."""
        return self.config.get('threat_detection', {})
    
    def get_api_config(self) -> Dict[str, Any]:
        """Get API configuration."""
        return self.config.get('api', {'host': '0.0.0.0', 'port': 5000})
    
    def get_dashboard_config(self) -> Dict[str, Any]:
        """Get dashboard configuration."""
        return self.config.get('dashboard', {})
    
    def reload(self):
        """Reload configuration from file."""
        self.config = self._load_config()
        self._setup_logging()
