#!/usr/bin/env python3
"""
SOCP Client Runner
"""

import asyncio
import sys

from client.client import main

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\nGoodbye!")
        sys.exit(0)
    except Exception as e:
        print(f"Error: {e}")
        sys.exit(1)