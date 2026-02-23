import dash
from dash import dcc, html, Input, Output, callback, dash_table
import dash_bootstrap_components as dbc
import plotly.graph_objs as go
import plotly.express as px
import pandas as pd
import json
from datetime import datetime, timedelta
import logging
from typing import Dict, Any

from config_manager import ConfigManager
from database_manager import DatabaseManager
from advanced_visualizations import AdvancedVisualizer
from loganalyzer import LogAnalyzer
from enhanced_threat_detection import EnhancedThreatDetector
from visualization import SecurityVisualizer

class SecurityDashboard:
    """Interactive web dashboard for security analysis."""
    
    def __init__(self, config_manager: ConfigManager):
        self.config_manager = config_manager
        self.db_manager = DatabaseManager(config_manager.get_database_config())
        self.logger = logging.getLogger(__name__)
        
        # Dashboard configuration
        self.dashboard_config = config_manager.get_dashboard_config()
        self.refresh_interval = self.dashboard_config.get('refresh_interval', 5)
        
        # Initialize Dash app
        self.app = dash.Dash(__name__, external_stylesheets=[dbc.themes.BOOTSTRAP])
        self.setup_layout()
        self.setup_callbacks()
    
    def setup_layout(self):
        """Setup dashboard layout."""
        self.app.layout = dbc.Container([
            # Header
            dbc.Row([
                dbc.Col([
                    html.H1("🛡️ Security Analysis Dashboard", 
                           className="text-center mb-4"),
                    html.Hr()
                ])
            ]),
            
            # Real-time stats cards
            dbc.Row([
                dbc.Col([
                    dbc.Card([
                        dbc.CardBody([
                            html.H4("Total Requests", className="card-title"),
                            html.H2(id="total-requests", children="0", 
                                   className="text-primary")
                        ])
                    ])
                ], width=3),
                dbc.Col([
                    dbc.Card([
                        dbc.CardBody([
                            html.H4("Unique IPs", className="card-title"),
                            html.H2(id="unique-ips", children="0", 
                                   className="text-info")
                        ])
                    ])
                ], width=3),
                dbc.Col([
                    dbc.Card([
                        dbc.CardBody([
                            html.H4("Active Threats", className="card-title"),
                            html.H2(id="active-threats", children="0", 
                                   className="text-danger")
                        ])
                    ])
                ], width=3),
                dbc.Col([
                    dbc.Card([
                        dbc.CardBody([
                            html.H4("System Health", className="card-title"),
                            html.H2(id="system-health", children="100%", 
                                   className="text-success")
                        ])
                    ])
                ], width=3)
            ], className="mb-4"),
            
            # Charts section
            dbc.Row([
                # Time series chart
                dbc.Col([
                    dbc.Card([
                        dbc.CardBody([
                            html.H5("Request Timeline", className="card-title"),
                            dcc.Graph(id="time-series-chart")
                        ])
                    ])
                ], width=8),
                
                # Threat distribution pie chart
                dbc.Col([
                    dbc.Card([
                        dbc.CardBody([
                            html.H5("Threat Distribution", className="card-title"),
                            dcc.Graph(id="threat-pie-chart")
                        ])
                    ])
                ], width=4)
            ], className="mb-4"),
            
            # Geographic and network analysis
            dbc.Row([
                dbc.Col([
                    dbc.Card([
                        dbc.CardBody([
                            html.H5("Geographic Threat Map", className="card-title"),
                            dcc.Graph(id="geo-map-chart")
                        ])
                    ])
                ], width=6),
                
                dbc.Col([
                    dbc.Card([
                        dbc.CardBody([
                            html.H5("Top Threat IPs", className="card-title"),
                            html.Div(id="top-threats-table")
                        ])
                    ])
                ], width=6)
            ], className="mb-4"),
            
            # Attack patterns and anomalies
            dbc.Row([
                dbc.Col([
                    dbc.Card([
                        dbc.CardBody([
                            html.H5("Attack Pattern Analysis", className="card-title"),
                            dcc.Graph(id="attack-patterns-chart")
                        ])
                    ])
                ], width=6),
                
                dbc.Col([
                    dbc.Card([
                        dbc.CardBody([
                            html.H5("Recent Anomalies", className="card-title"),
                            html.Div(id="anomalies-table")
                        ])
                    ])
                ], width=6)
            ], className="mb-4"),
            
            # Basic security analysis graphs
            dbc.Row([
                dbc.Col([
                    dbc.Card([
                        dbc.CardBody([
                            html.H5("IP Request Distribution", className="card-title"),
                            dcc.Graph(id="ip-distribution-chart")
                        ])
                    ])
                ], width=6),
                
                dbc.Col([
                    dbc.Card([
                        dbc.CardBody([
                            html.H5("Endpoint Access Heatmap", className="card-title"),
                            dcc.Graph(id="endpoint-heatmap-chart")
                        ])
                    ])
                ], width=6)
            ], className="mb-4"),
            
            # Auto-refresh interval
            dcc.Interval(
                id='interval-component',
                interval=self.refresh_interval * 1000,  # Convert to milliseconds
                n_intervals=0
            ),
            
            # Hidden divs for storing data
            html.Div(id='dashboard-data', style={'display': 'none'})
            
        ], fluid=True)
    
    def setup_callbacks(self):
        """Setup dashboard callbacks."""
        
        @self.app.callback(
            [Output('total-requests', 'children'),
             Output('unique-ips', 'children'),
             Output('active-threats', 'children'),
             Output('system-health', 'children'),
             Output('dashboard-data', 'children')],
            [Input('interval-component', 'n_intervals')]
        )
        def update_dashboard_stats(n):
            """Update dashboard statistics."""
            try:
                # Get database stats
                db_stats = self.db_manager.get_database_stats()
                total_requests = db_stats.get('log_entries_count', 0)
                
                # Get all threat data (not just last 24 hours)
                threat_history = self.db_manager.get_threat_history(hours=24*30)  # 30 days
                unique_ips = len(set(threat['ip_address'] for threat in threat_history))
                
                # Get all threats (not just last 24 hours)
                anomaly_summary = self.db_manager.get_anomaly_summary(hours=24*30)  # 30 days
                active_threats = anomaly_summary.get('total_anomalies', 0)
                
                # Calculate system health
                health_score = max(0, 100 - (active_threats * 2))
                system_health = f"{health_score}%"
                
                # Prepare dashboard data
                dashboard_data = {
                    'total_requests': total_requests,
                    'unique_ips': unique_ips,
                    'active_threats': active_threats,
                    'health_score': health_score,
                    'threat_history': threat_history,
                    'anomaly_summary': anomaly_summary
                }
                
                return (str(total_requests), str(unique_ips), 
                       str(active_threats), system_health, 
                       json.dumps(dashboard_data))
                
            except Exception as e:
                self.logger.error(f"Error updating dashboard stats: {e}")
                return ("0", "0", "0", "0%", "{}")
        
        @self.app.callback(
            Output('time-series-chart', 'figure'),
            [Input('dashboard-data', 'children')]
        )
        def update_time_series(dashboard_data_json):
            """Update time series chart."""
            try:
                dashboard_data = json.loads(dashboard_data_json) if dashboard_data_json else {}
                
                # Get request timeline from database
                timeline_data = self.db_manager.get_request_timeline(hours=24)
                
                if not timeline_data:
                    return go.Figure().add_annotation(
                        text="No data available",
                        xref="paper", yref="paper",
                        x=0.5, y=0.5, showarrow=False
                    )
                
                df = pd.DataFrame(timeline_data)
                
                fig = go.Figure()
                fig.add_trace(go.Scatter(
                    x=df['hour_bucket'],
                    y=df['request_count'],
                    mode='lines+markers',
                    name='Requests',
                    line=dict(color='blue', width=2)
                ))
                
                fig.add_trace(go.Scatter(
                    x=df['hour_bucket'],
                    y=df['unique_ips'],
                    mode='lines+markers',
                    name='Unique IPs',
                    line=dict(color='orange', width=2),
                    yaxis='y2'
                ))
                
                fig.update_layout(
                    title='Request Activity (Last 24 Hours)',
                    xaxis_title='Time',
                    yaxis_title='Request Count',
                    yaxis2=dict(
                        title='Unique IPs',
                        overlaying='y',
                        side='right'
                    ),
                    template='plotly_white',
                    height=400
                )
                
                return fig
                
            except Exception as e:
                self.logger.error(f"Error updating time series: {e}")
                return go.Figure()
        
        @self.app.callback(
            Output('threat-pie-chart', 'figure'),
            [Input('dashboard-data', 'children')]
        )
        def update_threat_pie(dashboard_data_json):
            """Update threat distribution pie chart."""
            try:
                dashboard_data = json.loads(dashboard_data_json) if dashboard_data_json else {}
                
                # Get threat data from database instead of anomalies
                threat_history = self.db_manager.get_threat_history(hours=24)
                
                if not threat_history:
                    return go.Figure().add_annotation(
                        text="No threat data available",
                        xref="paper", yref="paper",
                        x=0.5, y=0.5, showarrow=False
                    )
                
                # Group threats by severity level
                severity_counts = {'High': 0, 'Medium': 0, 'Low': 0}
                for threat in threat_history:
                    score = threat['threat_score']
                    if score > 70:
                        severity_counts['High'] += 1
                    elif score > 50:
                        severity_counts['Medium'] += 1
                    else:
                        severity_counts['Low'] += 1
                
                # Remove zero values
                severity_data = {k: v for k, v in severity_counts.items() if v > 0}
                
                if not severity_data:
                    return go.Figure().add_annotation(
                        text="No threat data available",
                        xref="paper", yref="paper",
                        x=0.5, y=0.5, showarrow=False
                    )
                
                fig = go.Figure(data=[go.Pie(
                    labels=list(severity_data.keys()),
                    values=list(severity_data.values()),
                    hole=0.3,
                    marker_colors=['red', 'orange', 'yellow']
                )])
                
                fig.update_layout(
                    title='Threat Severity Distribution',
                    template='plotly_white',
                    height=300
                )
                
                return fig
                
            except Exception as e:
                self.logger.error(f"Error updating threat pie chart: {e}")
                return go.Figure()
        
        @self.app.callback(
            Output('geo-map-chart', 'figure'),
            [Input('dashboard-data', 'children')]
        )
        def update_geo_map(dashboard_data_json):
            """Update geographic threat map."""
            try:
                # Get top threat IPs with geolocation data
                top_threats = self.db_manager.get_top_threat_ips(limit=20)
                
                if not top_threats:
                    return go.Figure().add_annotation(
                        text="No geographic data available",
                        xref="paper", yref="paper",
                        x=0.5, y=0.5, showarrow=False
                    )
                
                # This would need geolocation data integration
                # For now, create a simple scatter plot
                fig = go.Figure(data=go.Scattergeo(
                    lon=[0] * len(top_threats),  # Placeholder
                    lat=[0] * len(top_threats),  # Placeholder
                    text=[f"IP: {threat['ip_address']}" for threat in top_threats],
                    mode='markers',
                    marker=dict(
                        size=[threat['avg_threat_score'] / 2 for threat in top_threats],
                        color='red',
                        opacity=0.7
                    )
                ))
                
                fig.update_layout(
                    title='Geographic Threat Distribution',
                    geo=dict(showframe=False, showcoastlines=True),
                    template='plotly_white',
                    height=400
                )
                
                return fig
                
            except Exception as e:
                self.logger.error(f"Error updating geo map: {e}")
                return go.Figure()
        
        @self.app.callback(
            Output('top-threats-table', 'children'),
            [Input('dashboard-data', 'children')]
        )
        def update_top_threats_table(dashboard_data_json):
            """Update top threats table."""
            try:
                top_threats = self.db_manager.get_top_threat_ips(limit=10)
                
                if not top_threats:
                    return html.P("No threat data available")
                
                # Create data table
                data = [{
                    'IP Address': threat['ip_address'],
                    'Avg Threat Score': f"{threat['avg_threat_score']:.1f}",
                    'Max Threat Score': f"{threat['max_threat_score']:.1f}",
                    'Analysis Count': threat['analysis_count']
                } for threat in top_threats]
                
                return dash_table.DataTable(
                    data=data,
                    columns=[{'name': col, 'id': col} for col in data[0].keys()] if data else [],
                    style_cell={'textAlign': 'left', 'padding': '10px'},
                    style_header={'backgroundColor': 'rgb(230, 230, 230)', 'fontWeight': 'bold'},
                    style_data_conditional=[
                        {
                            'if': {'row_index': 'odd'},
                            'backgroundColor': 'rgb(248, 248, 248)'
                        }
                    ]
                )
                
            except Exception as e:
                self.logger.error(f"Error updating top threats table: {e}")
                return html.P("Error loading threat data")
        
        @self.app.callback(
            Output('attack-patterns-chart', 'figure'),
            [Input('dashboard-data', 'children')]
        )
        def update_attack_patterns(dashboard_data_json):
            """Update attack patterns chart."""
            try:
                # This would integrate with enhanced threat detection
                # For now, create sample data
                attack_types = {
                    'SQL Injection': 15,
                    'XSS': 8,
                    'Brute Force': 25,
                    'Path Traversal': 5,
                    'Command Injection': 3
                }
                
                fig = go.Figure(data=go.Bar(
                    x=list(attack_types.keys()),
                    y=list(attack_types.values()),
                    marker_color='darkred'
                ))
                
                fig.update_layout(
                    title='Attack Pattern Distribution',
                    xaxis_title='Attack Type',
                    yaxis_title='Count',
                    template='plotly_white',
                    height=300
                )
                
                return fig
                
            except Exception as e:
                self.logger.error(f"Error updating attack patterns: {e}")
                return go.Figure()
        
        @self.app.callback(
            Output('anomalies-table', 'children'),
            [Input('dashboard-data', 'children')]
        )
        def update_anomalies_table(dashboard_data_json):
            """Update recent anomalies table."""
            try:
                # Get recent anomalies from database
                anomaly_summary = self.db_manager.get_anomaly_summary(hours=24)
                
                # For now, create sample anomalies based on threat data
                # In a real implementation, this would use actual anomaly detection results
                top_threats = self.db_manager.get_top_threat_ips(limit=5)
                
                anomalies = []
                for threat in top_threats:
                    if threat['avg_threat_score'] > 60:  # High threat threshold
                        anomalies.append({
                            'timestamp': '2024-12-03 10:12:00',
                            'type': 'Suspicious Activity',
                            'severity': 'High' if threat['avg_threat_score'] > 70 else 'Medium',
                            'ip': threat['ip_address']
                        })
                
                if not anomalies:
                    return html.P("No recent anomalies")
                
                data = [{
                    'Timestamp': anomaly['timestamp'],
                    'Type': anomaly.get('type', 'Unknown'),
                    'Severity': anomaly.get('severity', 'Medium'),
                    'IP': anomaly.get('ip', 'N/A')
                } for anomaly in anomalies[:10]]
                
                return dash_table.DataTable(
                    data=data,
                    columns=[{'name': col, 'id': col} for col in data[0].keys()] if data else [],
                    style_cell={'textAlign': 'left', 'padding': '10px'},
                    style_header={'backgroundColor': 'rgb(230, 230, 230)', 'fontWeight': 'bold'},
                    style_data_conditional=[
                        {
                            'if': {'row_index': 'odd'},
                            'backgroundColor': 'rgb(248, 248, 248)'
                        }
                    ]
                )
                
            except Exception as e:
                self.logger.error(f"Error updating anomalies table: {e}")
                return html.P("Error loading anomaly data")
        
        @self.app.callback(
            Output('ip-distribution-chart', 'figure'),
            [Input('dashboard-data', 'children')]
        )
        def update_ip_distribution(dashboard_data_json):
            """Update IP request distribution chart."""
            try:
                # Get recent log entries from database
                import sqlite3
                with self.db_manager.get_connection() as conn:
                    cursor = conn.cursor()
                    cursor.execute('''
                        SELECT ip_address, COUNT(*) as request_count
                        FROM log_entries 
                        GROUP BY ip_address 
                        ORDER BY request_count DESC 
                        LIMIT 20
                    ''')
                    ip_data = cursor.fetchall()
                
                if not ip_data:
                    return go.Figure().add_annotation(
                        text="No IP data available",
                        xref="paper", yref="paper",
                        x=0.5, y=0.5, showarrow=False
                    )
                
                df = pd.DataFrame(ip_data, columns=['IP', 'Request Count'])
                
                fig = go.Figure(data=[go.Bar(
                    x=df['IP'],
                    y=df['Request Count'],
                    marker_color='rgba(58, 71, 80, 0.6)',
                    name='Requests'
                )])
                
                fig.update_layout(
                    title='Top 20 IP Addresses by Request Count',
                    xaxis_title='IP Address',
                    yaxis_title='Number of Requests',
                    template='plotly_white',
                    height=400,
                    xaxis_tickangle=-45
                )
                
                return fig
                
            except Exception as e:
                self.logger.error(f"Error updating IP distribution: {e}")
                return go.Figure()
        
        @self.app.callback(
            Output('endpoint-heatmap-chart', 'figure'),
            [Input('dashboard-data', 'children')]
        )
        def update_endpoint_heatmap(dashboard_data_json):
            """Update endpoint access heatmap."""
            try:
                # Get recent log entries from database
                import sqlite3
                with self.db_manager.get_connection() as conn:
                    cursor = conn.cursor()
                    cursor.execute('''
                        SELECT ip_address, endpoint, COUNT(*) as access_count
                        FROM log_entries 
                        GROUP BY ip_address, endpoint
                        ORDER BY access_count DESC
                    ''')
                    access_data = cursor.fetchall()
                
                if not access_data:
                    return go.Figure().add_annotation(
                        text="No endpoint data available",
                        xref="paper", yref="paper",
                        x=0.5, y=0.5, showarrow=False
                    )
                
                df = pd.DataFrame(access_data, columns=['IP', 'Endpoint', 'Access Count'])
                
                # Get top endpoints and IPs for better visualization
                top_endpoints = df['Endpoint'].value_counts().head(10).index
                top_ips = df['IP'].value_counts().head(10).index
                
                # Filter data
                filtered_df = df[
                    (df['Endpoint'].isin(top_endpoints)) & 
                    (df['IP'].isin(top_ips))
                ]
                
                # Create pivot table for heatmap
                pivot_df = filtered_df.pivot_table(
                    index='IP', 
                    columns='Endpoint', 
                    values='Access Count', 
                    fill_value=0
                )
                
                fig = go.Figure(data=go.Heatmap(
                    z=pivot_df.values,
                    x=pivot_df.columns,
                    y=pivot_df.index,
                    colorscale='Viridis',
                    showscale=True
                ))
                
                fig.update_layout(
                    title='Endpoint Access Heatmap (Top 10 IPs vs Top 10 Endpoints)',
                    xaxis_title='Endpoints',
                    yaxis_title='IP Addresses',
                    template='plotly_white',
                    height=400,
                    xaxis_tickangle=-45
                )
                
                return fig
                
            except Exception as e:
                self.logger.error(f"Error updating endpoint heatmap: {e}")
                return go.Figure()
    
    def run(self, host='127.0.0.1', port=8050, debug=False):
        """Run the dashboard."""
        self.logger.info(f"Starting dashboard on {host}:{port}")
        self.app.run(host=host, port=port, debug=debug)

# Standalone function for easy access
def create_dashboard(config_manager: ConfigManager) -> SecurityDashboard:
    """Create and return dashboard instance."""
    return SecurityDashboard(config_manager)
