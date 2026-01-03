#!/usr/bin/env python3
"""
SOCP Server Runner
"""

import asyncio
import argparse
import logging
import sys

from server.server import SOCPServer

def setup_logging(verbose: bool = False):
    """Configure logging"""
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )

async def main():
    """Main server entry point"""
    parser = argparse.ArgumentParser(description='SOCP Chat Server')
    parser.add_argument(
        '--host', 
        default='localhost',
        help='Host to bind to (default: localhost)'
    )
    parser.add_argument(
        '--port', 
        type=int,
        default=8001,
        help='Port to bind to (default: 8001)'
    )
    parser.add_argument(
        '--introducer',
        action='store_true',
        help='Run as introducer/bootstrap server'
    )
    parser.add_argument(
        '--verbose',
        action='store_true',
        help='Enable verbose logging'
    )
    parser.add_argument(
        '--key',
        type=str,
        help='Path to private key file (for bootstrap servers)'
    )
    
    args = parser.parse_args()
    
    # Setup logging
    setup_logging(args.verbose)
    
    # Create and start server
    server = SOCPServer(
        host=args.host,
        port=args.port,
        is_introducer=args.introducer,
        private_key_file=args.key
    )
    
    try:
        print(f"""
╔═══════════════════════════════════════╗
║         SOCP Chat Server v1.3         ║
╚═══════════════════════════════════════╝

Server ID: {server.server_id}
Binding to: {args.host}:{args.port}
Mode: {'Introducer' if args.introducer else 'Regular'}

Press Ctrl+C to stop...
""")
        
        await server.start()
        
    except KeyboardInterrupt:
        print("\nShutting down server...")
    except Exception as e:
        logging.error(f"Server error: {e}")
        sys.exit(1)

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\nGoodbye!")
        sys.exit(0)