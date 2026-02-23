#!/usr/bin/env python3
"""Quick database checker"""

import sqlite3

def check_database():
    conn = sqlite3.connect('log_analysis.db')
    cursor = conn.cursor()
    
    print("=== DATABASE CONTENT ===")
    
    # Check log entries
    cursor.execute("SELECT COUNT(*) FROM log_entries")
    log_count = cursor.fetchone()[0]
    print(f"Log entries: {log_count}")
    
    # Check analysis results
    cursor.execute("SELECT COUNT(*) FROM analysis_results")
    analysis_count = cursor.fetchone()[0]
    print(f"Analysis results: {analysis_count}")
    
    # Check threat scores
    cursor.execute("SELECT COUNT(*) FROM ip_threat_scores")
    threat_count = cursor.fetchone()[0]
    print(f"IP threat scores: {threat_count}")
    
    # Check anomalies
    cursor.execute("SELECT COUNT(*) FROM anomalies")
    anomaly_count = cursor.fetchone()[0]
    print(f"Anomalies: {anomaly_count}")
    
    # Show sample data
    print("\n=== SAMPLE LOG ENTRIES ===")
    cursor.execute("SELECT ip_address, endpoint, status_code, is_failed_login FROM log_entries LIMIT 5")
    for row in cursor.fetchall():
        print(f"IP: {row[0]}, Endpoint: {row[1]}, Status: {row[2]}, Failed Login: {row[3]}")
    
    print("\n=== SAMPLE THREAT SCORES ===")
    cursor.execute("SELECT ip_address, threat_score FROM ip_threat_scores LIMIT 5")
    for row in cursor.fetchall():
        print(f"IP: {row[0]}, Threat Score: {row[1]}")
    
    conn.close()

if __name__ == "__main__":
    check_database()
