"""
Context-Aware WAF with Zero-Trust & RL-Driven Self-Healing
Entry Point - Run this file to start the WAF
"""

import uvicorn
import argparse
import logging
from dotenv import load_dotenv; load_dotenv()
from app import create_app

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Context-Aware WAF")
    parser.add_argument("--host", default="127.0.0.1", help="Host to bind")
    parser.add_argument("--port", type=int, default=8080, help="Port to listen on")
    parser.add_argument("--reload", action="store_true", help="Enable hot reload (dev only)")
    parser.add_argument("--workers", type=int, default=1, help="Number of worker processes")
    args = parser.parse_args()

    print(r"""
  ██╗    ██╗ █████╗ ███████╗
  ██║    ██║██╔══██╗██╔════╝
  ██║ █╗ ██║███████║█████╗  
  ██║███╗██║██╔══██║██╔══╝  
  ╚███╔███╔╝██║  ██║██║     
   ╚══╝╚══╝ ╚═╝  ╚═╝╚═╝     
  Context-Aware WAF v1.0
  Zero-Trust + RL Self-Healing
    """)

    uvicorn.run(
        "app:create_app",
        host=args.host,
        port=args.port,
        reload=False,
        workers=args.workers,
        factory=True,
        log_level="info"
    )
