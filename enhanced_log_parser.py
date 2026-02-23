import re
import json
import logging
from datetime import datetime
from typing import Dict, List, Any, Optional
from abc import ABC, abstractmethod

class LogParser(ABC):
    """Abstract base class for log parsers."""
    
    @abstractmethod
    def parse_line(self, line: str) -> Optional[Dict[str, Any]]:
        """Parse a single log line."""
        pass
    
    @abstractmethod
    def get_format_name(self) -> str:
        """Get the format name."""
        pass

class ApacheCommonParser(LogParser):
    """Parser for Apache Common Log Format."""
    
    def __init__(self):
        self.pattern = re.compile(
            r'(\S+) (\S+) (\S+) \[([^\]]+)\] "(\S+) (\S+) \S+" (\d+) (\S+)'
        )
    
    def parse_line(self, line: str) -> Optional[Dict[str, Any]]:
        """Parse Apache Common log format."""
        match = self.pattern.match(line.strip())
        if not match:
            return None
        
        ip, ident, user, timestamp, method, endpoint, status_code, size = match.groups()
        
        return {
            'ip': ip,
            'timestamp': timestamp,
            'method': method,
            'endpoint': endpoint,
            'status_code': int(status_code),
            'size': int(size) if size.isdigit() else 0,
            'is_failed_login': self._is_failed_login(method, endpoint, int(status_code)),
            'extra_info': ''
        }
    
    def get_format_name(self) -> str:
        return "apache_common"
    
    def _is_failed_login(self, method: str, endpoint: str, status_code: int) -> bool:
        """Check if this is a failed login attempt."""
        return (method == 'POST' and 'login' in endpoint.lower() and status_code == 401)

class ApacheCombinedParser(LogParser):
    """Parser for Apache Combined Log Format."""
    
    def __init__(self):
        self.pattern = re.compile(
            r'(\S+) (\S+) (\S+) \[([^\]]+)\] "(\S+) (\S+) \S+" (\d+) (\S+) "([^"]*)" "([^"]*)"'
        )
    
    def parse_line(self, line: str) -> Optional[Dict[str, Any]]:
        """Parse Apache Combined log format."""
        match = self.pattern.match(line.strip())
        if not match:
            return None
        
        ip, ident, user, timestamp, method, endpoint, status_code, size, referer, user_agent = match.groups()
        
        return {
            'ip': ip,
            'timestamp': timestamp,
            'method': method,
            'endpoint': endpoint,
            'status_code': int(status_code),
            'size': int(size) if size.isdigit() else 0,
            'referer': referer,
            'user_agent': user_agent,
            'is_failed_login': self._is_failed_login(method, endpoint, int(status_code), user_agent),
            'extra_info': f"Referer: {referer}, User-Agent: {user_agent}"
        }
    
    def get_format_name(self) -> str:
        return "apache_combined"
    
    def _is_failed_login(self, method: str, endpoint: str, status_code: int, user_agent: str) -> bool:
        """Check if this is a failed login attempt."""
        return (method == 'POST' and 'login' in endpoint.lower() and status_code == 401) or \
               (status_code == 401 and 'Invalid credentials' in user_agent)

class NginxParser(LogParser):
    """Parser for Nginx log format."""
    
    def __init__(self):
        # Standard Nginx log format
        self.pattern = re.compile(
            r'(\S+) - (\S+) \[([^\]]+)\] "(\S+) (\S+) \S+" (\d+) (\d+) "([^"]*)" "([^"]*)"'
        )
    
    def parse_line(self, line: str) -> Optional[Dict[str, Any]]:
        """Parse Nginx log format."""
        match = self.pattern.match(line.strip())
        if not match:
            return None
        
        ip, remote_user, timestamp, method, endpoint, status_code, size, referer, user_agent = match.groups()
        
        return {
            'ip': ip,
            'timestamp': timestamp,
            'method': method,
            'endpoint': endpoint,
            'status_code': int(status_code),
            'size': int(size) if size.isdigit() else 0,
            'remote_user': remote_user,
            'referer': referer,
            'user_agent': user_agent,
            'is_failed_login': self._is_failed_login(method, endpoint, int(status_code)),
            'extra_info': f"Remote User: {remote_user}, User-Agent: {user_agent}"
        }
    
    def get_format_name(self) -> str:
        return "nginx"
    
    def _is_failed_login(self, method: str, endpoint: str, status_code: int) -> bool:
        """Check if this is a failed login attempt."""
        return (method == 'POST' and 'login' in endpoint.lower() and status_code == 401)

class JSONLogParser(LogParser):
    """Parser for JSON structured logs."""
    
    def parse_line(self, line: str) -> Optional[Dict[str, Any]]:
        """Parse JSON log format."""
        try:
            log_data = json.loads(line.strip())
            
            # Extract common fields with flexible naming
            ip = log_data.get('ip') or log_data.get('client_ip') or log_data.get('remote_addr')
            timestamp = log_data.get('timestamp') or log_data.get('time') or log_data.get('@timestamp')
            method = log_data.get('method') or log_data.get('request_method')
            endpoint = log_data.get('endpoint') or log_data.get('path') or log_data.get('uri')
            status_code = log_data.get('status') or log_data.get('status_code') or log_data.get('response_code')
            user_agent = log_data.get('user_agent') or log_data.get('agent')
            
            if not all([ip, timestamp, method, endpoint, status_code]):
                return None
            
            return {
                'ip': ip,
                'timestamp': timestamp,
                'method': method,
                'endpoint': endpoint,
                'status_code': int(status_code),
                'user_agent': user_agent,
                'is_failed_login': self._is_failed_login(method, endpoint, int(status_code), log_data),
                'extra_info': json.dumps(log_data)
            }
            
        except json.JSONDecodeError:
            return None
    
    def get_format_name(self) -> str:
        return "json"
    
    def _is_failed_login(self, method: str, endpoint: str, status_code: int, log_data: Dict) -> bool:
        """Check if this is a failed login attempt."""
        return (method == 'POST' and 'login' in endpoint.lower() and status_code == 401) or \
               (log_data.get('message') and 'Invalid credentials' in log_data['message'])

class SyslogParser(LogParser):
    """Parser for Syslog format."""
    
    def __init__(self):
        # RFC3164 Syslog format
        self.pattern = re.compile(
            r'<(\d+)>(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(.*)'
        )
    
    def parse_line(self, line: str) -> Optional[Dict[str, Any]]:
        """Parse Syslog format."""
        match = self.pattern.match(line.strip())
        if not match:
            return None
        
        priority, timestamp, hostname, message = match.groups()
        
        # Extract IP and other info from message
        ip_match = re.search(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', message)
        ip = ip_match.group(1) if ip_match else hostname
        
        # Try to extract HTTP info from message
        http_match = re.search(r'"(\w+)\s+([^\s]+)\s+[^"]*"\s+(\d+)', message)
        if http_match:
            method, endpoint, status_code = http_match.groups()
        else:
            method = 'UNKNOWN'
            endpoint = message[:50]  # First 50 chars of message
            status_code = 200
        
        return {
            'ip': ip,
            'timestamp': timestamp,
            'method': method,
            'endpoint': endpoint,
            'status_code': int(status_code),
            'hostname': hostname,
            'priority': int(priority),
            'message': message,
            'is_failed_login': self._is_failed_login(message),
            'extra_info': f"Hostname: {hostname}, Priority: {priority}, Message: {message}"
        }
    
    def get_format_name(self) -> str:
        return "syslog"
    
    def _is_failed_login(self, message: str) -> bool:
        """Check if this is a failed login attempt."""
        return 'failed' in message.lower() and 'login' in message.lower()

class WindowsEventLogParser(LogParser):
    """Parser for Windows Event Log format."""
    
    def __init__(self):
        # Pattern for Windows Event Log XML/text format
        self.pattern = re.compile(
            r'(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(\d+)\s+(.*)'
        )
    
    def parse_line(self, line: str) -> Optional[Dict[str, Any]]:
        """Parse Windows Event Log format."""
        match = self.pattern.match(line.strip())
        if not match:
            return None
        
        timestamp, source, event_id, message = match.groups()
        
        # Extract IP from message if present
        ip_match = re.search(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', message)
        ip = ip_match.group(1) if ip_match else '0.0.0.0'
        
        # Determine if it's a security event
        is_security = source.lower() in ['security', 'microsoft-windows-security-auditing']
        
        return {
            'ip': ip,
            'timestamp': timestamp,
            'method': 'EVENT',
            'endpoint': f"/event/{event_id}",
            'status_code': 200 if is_security else 404,
            'source': source,
            'event_id': int(event_id),
            'message': message,
            'is_failed_login': self._is_failed_login(message, event_id),
            'extra_info': f"Source: {source}, Event ID: {event_id}, Message: {message}"
        }
    
    def get_format_name(self) -> str:
        return "windows_event"
    
    def _is_failed_login(self, message: str, event_id: int) -> bool:
        """Check if this is a failed login attempt."""
        return (4625 in [event_id] or  # Failed logon
                'failed' in message.lower() and 'logon' in message.lower())

class EnhancedLogAnalyzer:
    """Enhanced log analyzer with multiple format support."""
    
    def __init__(self, log_format: str = 'auto'):
        self.log_format = log_format
        self.logger = logging.getLogger(__name__)
        
        # Initialize parsers
        self.parsers = {
            'apache_common': ApacheCommonParser(),
            'apache_combined': ApacheCombinedParser(),
            'nginx': NginxParser(),
            'json': JSONLogParser(),
            'syslog': SyslogParser(),
            'windows_event': WindowsEventLogParser()
        }
        
        self.selected_parser = None
        self.parsed_entries = []
    
    def detect_format(self, sample_lines: List[str]) -> str:
        """Detect log format from sample lines."""
        format_scores = {format_name: 0 for format_name in self.parsers.keys()}
        
        for line in sample_lines[:10]:  # Test first 10 lines
            for format_name, parser in self.parsers.items():
                if parser.parse_line(line):
                    format_scores[format_name] += 1
        
        # Return format with highest score
        best_format = max(format_scores, key=format_scores.get)
        self.logger.info(f"Detected log format: {best_format} (score: {format_scores[best_format]})")
        
        return best_format
    
    def parse_log_file(self, file_path: str, log_format: str = None) -> List[Dict[str, Any]]:
        """Parse log file with automatic or specified format detection."""
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as file:
                lines = file.readlines()
            
            if not lines:
                self.logger.warning("Log file is empty")
                return []
            
            # Determine format
            if log_format:
                target_format = log_format
            elif self.log_format == 'auto':
                target_format = self.detect_format(lines)
            else:
                target_format = self.log_format
            
            # Get parser
            if target_format not in self.parsers:
                raise ValueError(f"Unsupported log format: {target_format}")
            
            self.selected_parser = self.parsers[target_format]
            
            # Parse all lines
            parsed_entries = []
            failed_lines = 0
            
            for i, line in enumerate(lines):
                try:
                    parsed_entry = self.selected_parser.parse_line(line)
                    if parsed_entry:
                        parsed_entries.append(parsed_entry)
                    else:
                        failed_lines += 1
                except Exception as e:
                    self.logger.warning(f"Error parsing line {i+1}: {e}")
                    failed_lines += 1
            
            self.parsed_entries = parsed_entries
            
            success_rate = (len(parsed_entries) / len(lines)) * 100 if lines else 0
            self.logger.info(f"Parsed {len(parsed_entries)}/{len(lines)} lines ({success_rate:.1f}% success rate)")
            
            if failed_lines > 0:
                self.logger.warning(f"Failed to parse {failed_lines} lines")
            
            return parsed_entries
            
        except Exception as e:
            self.logger.error(f"Error parsing log file: {e}")
            raise
    
    def get_supported_formats(self) -> List[str]:
        """Get list of supported log formats."""
        return list(self.parsers.keys())
    
    def get_format_info(self) -> Dict[str, Any]:
        """Get information about current parsing format."""
        if not self.selected_parser:
            return {'error': 'No format selected'}
        
        return {
            'format_name': self.selected_parser.get_format_name(),
            'parsed_entries': len(self.parsed_entries),
            'supported_formats': self.get_supported_formats()
        }
    
    def validate_format(self, file_path: str, format_name: str) -> Dict[str, Any]:
        """Validate if a file matches a specific format."""
        if format_name not in self.parsers:
            return {'valid': False, 'error': f'Unsupported format: {format_name}'}
        
        parser = self.parsers[format_name]
        
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as file:
                lines = file.readlines()
            
            if not lines:
                return {'valid': False, 'error': 'File is empty'}
            
            # Test first 100 lines
            test_lines = lines[:100]
            successful_parses = 0
            
            for line in test_lines:
                if parser.parse_line(line):
                    successful_parses += 1
            
            success_rate = (successful_parses / len(test_lines)) * 100
            
            return {
                'valid': success_rate > 80,  # Consider valid if >80% success rate
                'success_rate': success_rate,
                'tested_lines': len(test_lines),
                'successful_parses': successful_parses
            }
            
        except Exception as e:
            return {'valid': False, 'error': str(e)}
