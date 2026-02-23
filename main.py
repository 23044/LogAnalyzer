#!/usr/bin/env python3
"""
Advanced Log Analyzer - Main Entry Point
Version 2.0.0

A comprehensive security log analysis tool with real-time monitoring,
machine learning-based threat detection, and interactive visualizations.
"""

import sys
import logging
from pathlib import Path

# Import the CLI interface
from cli import main as cli_main

def setup_logging():
    """Setup basic logging configuration."""
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        handlers=[
            logging.StreamHandler(sys.stdout),
            logging.FileHandler('log_analyzer.log')
        ]
    )

def check_dependencies():
    """Check if required dependencies are available."""
    missing_deps = []
    
    try:
        import yaml
    except ImportError:
        missing_deps.append('pyyaml')
    
    try:
        import plotly
    except ImportError:
        missing_deps.append('plotly')
    
    try:
        import pandas
    except ImportError:
        missing_deps.append('pandas')
    
    try:
        import sklearn
    except ImportError:
        missing_deps.append('scikit-learn')
    
    if missing_deps:
        print("❌ Missing dependencies:")
        for dep in missing_deps:
            print(f"   - {dep}")
        print("\nInstall with: pip install -r requirements.txt")
        sys.exit(1)
    
    print("✅ All dependencies found")

def main():
    """Main entry point for the application."""
    print("🛡️  Advanced Log Analyzer v2.0.0")
    print("=" * 50)
    
    # Setup logging
    setup_logging()
    logger = logging.getLogger(__name__)
    
    # Check dependencies
    try:
        check_dependencies()
    except Exception as e:
        logger.error(f"Dependency check failed: {e}")
        sys.exit(1)
    
    # Check if config file exists
    config_file = Path('config.yaml')
    if not config_file.exists():
        print("⚠️  Configuration file 'config.yaml' not found.")
        print("   Using default configuration.")
    
    # If no arguments provided, show help
    if len(sys.argv) == 1:
        print("\n📖 Usage Examples:")
        print("   python main.py analyze sample.log")
        print("   python main.py monitor sample.log --real-time")
        print("   python main.py dashboard --port 8050")
        print("   python main.py api --port 5000")
        print("   python main.py config --show")
        print("\nFor detailed help: python main.py --help")
        return
    
    # Delegate to CLI
    try:
        cli_main()
    except KeyboardInterrupt:
        print("\n\n👋 Operation cancelled by user")
        sys.exit(0)
    except Exception as e:
        logger.error(f"Application error: {e}")
        print(f"\n❌ Error: {e}")
        print("Use --verbose for detailed error information")
        sys.exit(1)

if __name__ == "__main__":
    main()