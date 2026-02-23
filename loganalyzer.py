import re
import csv
from collections import defaultdict
from enhanced_log_parser import EnhancedLogAnalyzer

class LogAnalyzer:
    def __init__(self, log_file_path='sample.log', log_format='apache_combined'):
        self.log_file_path = log_file_path
        self.log_format = log_format
        self.log_entries = []
        self.ip_requests = defaultdict(int)
        self.endpoint_counts = defaultdict(int)
        self.failed_login_attempts = defaultdict(int)
        
        # Initialize enhanced log parser
        self.enhanced_parser = EnhancedLogAnalyzer(log_format)
    
    def parse_log_file(self):
        # Use enhanced log parser
        self.log_entries = self.enhanced_parser.parse_log_file(self.log_file_path, self.log_format)
        
        # Update statistics
        for entry in self.log_entries:
            self.ip_requests[entry['ip']] += 1
            self.endpoint_counts[entry['endpoint']] += 1
            if entry.get('is_failed_login', False):
                self.failed_login_attempts[entry['ip']] += 1
    
    def identify_suspicious_activity(self, threshold=3):

        return {ip: count for ip, count in self.failed_login_attempts.items() if count > threshold}
    
    def generate_report(self):
        print("\n/////// Log Analysis Report //////")
        print("-" * 40)
        # IP Request Counts
        print("\nIP Request Counts:")
        for ip, count in sorted(self.ip_requests.items(), key=lambda x: x[1], reverse=True):
            print(f"{ip:<20} {count}")
        # Most Frequently Accessed Endpoint
        print("\nMost Frequently Accessed Endpoint:")
        most_accessed_endpoint = max(self.endpoint_counts.items(), key=lambda x: x[1])
        print(f"{most_accessed_endpoint[0]} (Accessed {most_accessed_endpoint[1]} times)")
        # Suspicious Activity
        print("\nSuspicious Activity Detected:")
        suspicious_ips = self.identify_suspicious_activity()
        if suspicious_ips:
            for ip, count in sorted(suspicious_ips.items(), key=lambda x: x[1], reverse=True):
                print(f"{ip:<20} {count} failed login attempts")
        else:
            print("No suspicious IPs detected.")
    
    def save_results_to_csv(self, output_file='log_analysis_results.csv'):
        with open(output_file, 'w', newline='') as csvfile:
            csv_writer = csv.writer(csvfile)
            # IP Requests Section
            csv_writer.writerow(['Requests per IP'])
            csv_writer.writerow(['IP Address', 'Request Count'])
            for ip, count in sorted(self.ip_requests.items(), key=lambda x: x[1], reverse=True):
                csv_writer.writerow([ip, count])
            # Most Accessed Endpoint Section
            csv_writer.writerow([])  
            csv_writer.writerow(['Most Accessed Endpoint'])
            csv_writer.writerow(['Endpoint', 'Access Count'])
            most_accessed = max(self.endpoint_counts.items(), key=lambda x: x[1])
            csv_writer.writerow(most_accessed)
            # Suspicious Activity Section
            csv_writer.writerow([]) 
            csv_writer.writerow(['Suspicious Activity'])
            csv_writer.writerow(['IP Address', 'Failed Login Count'])
            suspicious_ips = self.identify_suspicious_activity()
            for ip, count in sorted(suspicious_ips.items(), key=lambda x: x[1], reverse=True):
                csv_writer.writerow([ip, count])
        
        print(f"\nResults saved to {output_file}")