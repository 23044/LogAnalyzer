import plotly.graph_objs as go
import plotly.express as px
import plotly.io as pio
from plotly.subplots import make_subplots
import pandas as pd
import numpy as np
from datetime import datetime, timedelta
from typing import Dict, List, Any
import folium
from folium.plugins import HeatMap, TimestampedGeoJson
import json
import logging

class AdvancedVisualizer:
    """Advanced visualization system with time series and geographic mapping."""
    
    def __init__(self, log_analyzer, config: Dict[str, Any] = None):
        self.log_analyzer = log_analyzer
        self.config = config or {}
        self.logger = logging.getLogger(__name__)
        
        # Visualization settings
        self.theme = self.config.get('visualization', {}).get('theme', 'plotly_white')
        self.color_palette = self.config.get('visualization', {}).get('color_palette', 'viridis')
        
        # Prepare data
        self.df = self._prepare_dataframe()
    
    def _prepare_dataframe(self) -> pd.DataFrame:
        """Prepare DataFrame for visualization."""
        data = []
        
        for entry in self.log_analyzer.log_entries:
            try:
                timestamp = datetime.strptime(entry['timestamp'], '%d/%b/%Y:%H:%M:%S %z')
                data.append({
                    'timestamp': timestamp,
                    'ip': entry['ip'],
                    'method': entry['method'],
                    'endpoint': entry['endpoint'],
                    'status_code': int(entry['status_code']),
                    'is_failed_login': entry.get('is_failed_login', False),
                    'hour': timestamp.hour,
                    'day_of_week': timestamp.strftime('%A'),
                    'date': timestamp.date()
                })
            except Exception as e:
                self.logger.warning(f"Error parsing entry: {e}")
                continue
        
        return pd.DataFrame(data)
    
    def create_time_series_dashboard(self) -> str:
        """Create comprehensive time series dashboard."""
        if self.df.empty:
            return "<p>No data available for visualization</p>"
        
        # Create subplots
        fig = make_subplots(
            rows=3, cols=2,
            subplot_titles=('Requests Over Time', 'Failed Login Attempts',
                          'Status Code Distribution', 'Hourly Request Pattern',
                          'Daily Request Pattern', 'Geographic Distribution'),
            specs=[[{"secondary_y": False}, {"secondary_y": False}],
                   [{"secondary_y": False}, {"secondary_y": False}],
                   [{"secondary_y": False}, {"type": "scattergeo"}]]
        )
        
        # 1. Requests over time
        hourly_requests = self.df.set_index('timestamp').resample('H').size()
        fig.add_trace(
            go.Scatter(x=hourly_requests.index, y=hourly_requests.values,
                      mode='lines+markers', name='Requests per Hour',
                      line=dict(color='blue')),
            row=1, col=1
        )
        
        # 2. Failed login attempts over time
        failed_logins = self.df[self.df['is_failed_login']].set_index('timestamp').resample('H').size()
        fig.add_trace(
            go.Scatter(x=failed_logins.index, y=failed_logins.values,
                      mode='lines+markers', name='Failed Logins',
                      line=dict(color='red')),
            row=1, col=2
        )
        
        # 3. Status code distribution
        status_counts = self.df['status_code'].value_counts()
        fig.add_trace(
            go.Bar(x=status_counts.index, y=status_counts.values,
                  name='Status Codes', marker_color='lightblue'),
            row=2, col=1
        )
        
        # 4. Hourly pattern
        hourly_pattern = self.df.groupby('hour').size()
        fig.add_trace(
            go.Bar(x=hourly_pattern.index, y=hourly_pattern.values,
                  name='Requests by Hour', marker_color='orange'),
            row=2, col=2
        )
        
        # 5. Daily pattern
        daily_pattern = self.df.groupby('day_of_week').size()
        fig.add_trace(
            go.Bar(x=daily_pattern.index, y=daily_pattern.values,
                  name='Requests by Day', marker_color='green'),
            row=3, col=1
        )
        
        # Update layout
        fig.update_layout(
            height=1200,
            title_text="Security Analysis Time Series Dashboard",
            template=self.theme,
            showlegend=True
        )
        
        # Save to HTML
        pio.write_html(fig, file='time_series_dashboard.html')
        return fig.to_html(full_html=False)
    
    def create_geographic_heatmap(self, geolocation_data: Dict[str, Dict]) -> str:
        """Create geographic threat heatmap."""
        if not geolocation_data:
            return "<p>No geolocation data available</p>"
        
        # Create base map
        center_lat = 20.0  # Default center
        center_lon = 0.0
        
        # Calculate center from data
        valid_locations = [(data.get('latitude'), data.get('longitude')) 
                          for data in geolocation_data.values() 
                          if data.get('latitude') and data.get('longitude')]
        
        if valid_locations:
            center_lat = np.mean([loc[0] for loc in valid_locations])
            center_lon = np.mean([loc[1] for loc in valid_locations])
        
        m = folium.Map(location=[center_lat, center_lon], zoom_start=2)
        
        # Prepare heat data
        heat_data = []
        for ip, data in geolocation_data.items():
            if data.get('latitude') and data.get('longitude'):
                # Use threat score as weight if available
                weight = data.get('threat_score', 1)
                heat_data.append([data['latitude'], data['longitude'], weight])
                
                # Add marker for high-threat IPs
                if weight > 50:
                    folium.Marker(
                        location=[data['latitude'], data['longitude']],
                        popup=f"IP: {ip}<br>Threat Score: {weight}<br>Country: {data.get('country', 'Unknown')}",
                        icon=folium.Icon(color='red', icon='warning')
                    ).add_to(m)
        
        # Add heatmap layer
        if heat_data:
            HeatMap(heat_data, radius=15, blur=10, gradient={
                0.0: 'blue',
                0.3: 'cyan',
                0.5: 'lime',
                0.7: 'yellow',
                1.0: 'red'
            }).add_to(m)
        
        # Save map
        m.save('geographic_heatmap.html')
        return m._repr_html_()
    
    def create_threat_timeline(self, threat_data: List[Dict[str, Any]]) -> str:
        """Create interactive threat timeline."""
        if not threat_data:
            return "<p>No threat data available</p>"
        
        # Prepare timeline data
        timeline_data = []
        for threat in threat_data:
            timeline_data.append({
                'timestamp': threat.get('timestamp', ''),
                'threat_type': threat.get('type', 'unknown'),
                'ip': threat.get('ip', ''),
                'severity': threat.get('confidence', 0) * 100,
                'description': threat.get('description', '')
            })
        
        df_timeline = pd.DataFrame(timeline_data)
        
        # Create timeline visualization
        fig = px.scatter(
            df_timeline,
            x='timestamp',
            y='threat_type',
            size='severity',
            color='severity',
            hover_data=['ip', 'description'],
            title='Threat Detection Timeline',
            color_continuous_scale='Reds',
            size_max=20
        )
        
        fig.update_layout(
            xaxis_title="Timestamp",
            yaxis_title="Threat Type",
            template=self.theme,
            height=600
        )
        
        pio.write_html(fig, file='threat_timeline.html')
        return fig.to_html(full_html=False)
    
    def create_ip_network_graph(self) -> str:
        """Create IP network relationship graph."""
        if self.df.empty:
            return "<p>No data available for network graph</p>"
        
        # Analyze IP communication patterns
        ip_stats = self.df.groupby('ip').agg({
            'endpoint': 'count',
            'is_failed_login': 'sum',
            'status_code': lambda x: (x >= 400).sum()
        }).rename(columns={
            'endpoint': 'total_requests',
            'is_failed_login': 'failed_logins',
            'status_code': 'error_count'
        })
        
        # Create network visualization
        fig = go.Figure()
        
        # Add nodes for each IP
        for i, (ip, stats) in enumerate(ip_stats.iterrows()):
            # Node size based on request count
            node_size = min(stats['total_requests'] / 10, 50)
            
            # Node color based on threat level
            if stats['failed_logins'] > 5:
                node_color = 'red'
            elif stats['error_count'] > stats['total_requests'] * 0.5:
                node_color = 'orange'
            else:
                node_color = 'lightblue'
            
            fig.add_trace(go.Scatter(
                x=[i],
                y=[0],
                mode='markers+text',
                marker=dict(size=node_size, color=node_color),
                text=ip,
                textposition="top center",
                name=ip,
                hovertemplate=f"<b>{ip}</b><br>" +
                             f"Requests: {stats['total_requests']}<br>" +
                             f"Failed Logins: {stats['failed_logins']}<br>" +
                             f"Errors: {stats['error_count']}<extra></extra>"
            ))
        
        fig.update_layout(
            title="IP Network Analysis",
            xaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
            yaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
            template=self.theme,
            height=400,
            showlegend=False
        )
        
        pio.write_html(fig, file='ip_network_graph.html')
        return fig.to_html(full_html=False)
    
    def create_attack_pattern_analysis(self, signature_threats: List[Dict[str, Any]]) -> str:
        """Create attack pattern analysis visualization."""
        if not signature_threats:
            return "<p>No attack pattern data available</p>"
        
        # Analyze attack patterns
        attack_types = {}
        attack_timeline = []
        
        for threat in signature_threats:
            for indicator in threat.get('threat_indicators', []):
                attack_type = indicator['type']
                attack_types[attack_type] = attack_types.get(attack_type, 0) + 1
                
                attack_timeline.append({
                    'timestamp': threat['timestamp'],
                    'attack_type': attack_type,
                    'confidence': indicator['confidence'],
                    'ip': threat['ip']
                })
        
        # Create subplots
        fig = make_subplots(
            rows=2, cols=2,
            subplot_titles=('Attack Type Distribution', 'Attack Timeline',
                          'Confidence Levels', 'Top Attacker IPs'),
            specs=[[{"type": "pie"}, {"type": "scatter"}],
                   [{"type": "bar"}, {"type": "bar"}]]
        )
        
        # 1. Attack type distribution (pie chart)
        if attack_types:
            fig.add_trace(
                go.Pie(labels=list(attack_types.keys()),
                      values=list(attack_types.values()),
                      name="Attack Types"),
                row=1, col=1
            )
        
        # 2. Attack timeline
        if attack_timeline:
            df_timeline = pd.DataFrame(attack_timeline)
            for attack_type in df_timeline['attack_type'].unique():
                type_data = df_timeline[df_timeline['attack_type'] == attack_type]
                fig.add_trace(
                    go.Scatter(x=type_data['timestamp'], y=type_data['attack_type'],
                              mode='markers', name=attack_type,
                              marker=dict(size=8)),
                    row=1, col=2
                )
        
        # 3. Confidence levels
        confidence_data = [indicator['confidence'] for threat in signature_threats 
                          for indicator in threat.get('threat_indicators', [])]
        if confidence_data:
            fig.add_trace(
                go.Histogram(x=confidence_data, name="Confidence Levels",
                           marker_color='lightcoral'),
                row=2, col=1
            )
        
        # 4. Top attacker IPs
        ip_counts = {}
        for threat in signature_threats:
            ip = threat['ip']
            ip_counts[ip] = ip_counts.get(ip, 0) + 1
        
        if ip_counts:
            top_ips = sorted(ip_counts.items(), key=lambda x: x[1], reverse=True)[:10]
            fig.add_trace(
                go.Bar(x=[ip for ip, count in top_ips],
                      y=[count for ip, count in top_ips],
                      name="Top Attacker IPs",
                      marker_color='darkred'),
                row=2, col=2
            )
        
        fig.update_layout(
            height=800,
            title_text="Attack Pattern Analysis",
            template=self.theme,
            showlegend=True
        )
        
        pio.write_html(fig, file='attack_pattern_analysis.html')
        return fig.to_html(full_html=False)
    
    def create_real_time_dashboard(self, real_time_data: Dict[str, Any]) -> str:
        """Create real-time monitoring dashboard."""
        fig = make_subplots(
            rows=2, cols=2,
            subplot_titles=('Live Request Rate', 'Active Threats',
                          'Geographic Threat Map', 'System Status'),
            specs=[[{"secondary_y": False}, {"secondary_y": False}],
                   [{"type": "scattergeo"}, {"type": "indicator"}]]
        )
        
        # Live request rate
        if 'request_timeline' in real_time_data:
            timeline = real_time_data['request_timeline']
            fig.add_trace(
                go.Scatter(x=timeline['timestamps'], y=timeline['counts'],
                          mode='lines+markers', name='Requests/Minute',
                          line=dict(color='blue', width=2)),
                row=1, col=1
            )
        
        # Active threats
        if 'active_threats' in real_time_data:
            threats = real_time_data['active_threats']
            fig.add_trace(
                go.Bar(x=list(threats.keys()), y=list(threats.values()),
                      name='Active Threats', marker_color='red'),
                row=1, col=2
            )
        
        # System status indicator
        if 'system_status' in real_time_data:
            status = real_time_data['system_status']
            fig.add_trace(
                go.Indicator(
                    mode="gauge+number+delta",
                    value=status.get('health_score', 0),
                    domain={'x': [0, 1], 'y': [0, 1]},
                    title={'text': "System Health"},
                    gauge={
                        'axis': {'range': [None, 100]},
                        'bar': {'color': "darkgreen"},
                        'steps': [
                            {'range': [0, 50], 'color': "lightgray"},
                            {'range': [50, 80], 'color': "yellow"},
                            {'range': [80, 100], 'color': "lightgreen"}
                        ],
                        'threshold': {
                            'line': {'color': "red", 'width': 4},
                            'thickness': 0.75,
                            'value': 90
                        }
                    }
                ),
                row=2, col=2
            )
        
        fig.update_layout(
            height=800,
            title_text="Real-Time Security Dashboard",
            template=self.theme,
            showlegend=True
        )
        
        pio.write_html(fig, file='real_time_dashboard.html')
        return fig.to_html(full_html=False)
    
    def generate_comprehensive_report(self, analysis_data: Dict[str, Any]) -> str:
        """Generate comprehensive HTML report with all visualizations."""
        html_template = """
        <!DOCTYPE html>
        <html>
        <head>
            <title>Security Analysis Report</title>
            <script src="https://cdn.plot.ly/plotly-latest.min.js"></script>
            <style>
                body { font-family: Arial, sans-serif; margin: 20px; }
                .header { text-align: center; background-color: #f0f0f0; padding: 20px; }
                .section { margin: 20px 0; padding: 15px; border: 1px solid #ddd; }
                .chart { margin: 10px 0; }
            </style>
        </head>
        <body>
            <div class="header">
                <h1>Advanced Security Analysis Report</h1>
                <p>Generated on: {timestamp}</p>
            </div>
            
            <div class="section">
                <h2>Executive Summary</h2>
                <p>Total Requests: {total_requests}</p>
                <p>Unique IPs: {unique_ips}</p>
                <p>Threats Detected: {threats_detected}</p>
            </div>
            
            <div class="section">
                <h2>Time Series Analysis</h2>
                <div class="chart">{time_series_chart}</div>
            </div>
            
            <div class="section">
                <h2>Geographic Analysis</h2>
                <div class="chart">{geo_chart}</div>
            </div>
            
            <div class="section">
                <h2>Threat Analysis</h2>
                <div class="chart">{threat_chart}</div>
            </div>
            
            <div class="section">
                <h2>Network Analysis</h2>
                <div class="chart">{network_chart}</div>
            </div>
        </body>
        </html>
        """
        
        # Generate individual charts
        time_series_chart = self.create_time_series_dashboard()
        
        # This would be called with actual data
        geo_chart = self.create_geographic_heatmap(analysis_data.get('geolocation_data', {}))
        threat_chart = self.create_attack_pattern_analysis(analysis_data.get('signature_threats', []))
        network_chart = self.create_ip_network_graph()
        
        return html_template.format(
            timestamp=datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            total_requests=analysis_data.get('total_requests', 0),
            unique_ips=analysis_data.get('unique_ips', 0),
            threats_detected=len(analysis_data.get('threats', [])),
            time_series_chart=time_series_chart,
            geo_chart=geo_chart,
            threat_chart=threat_chart,
            network_chart=network_chart
        )
