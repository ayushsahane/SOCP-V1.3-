#!/usr/bin/env python3
"""
Simplified SOCP Client - For Testing Without Encryption
This version sends plain text messages for easier testing
"""

import asyncio
import json
import uuid
import time
import websockets
import aioconsole
from colorama import Fore, Style, init

# Initialize colorama
init(autoreset=True)

class SimpleSOCPClient:
    def __init__(self):
        self.user_id = None
        self.websocket = None
        self.connected = False
        self.running = True
        
    async def start(self):
        """Start the client"""
        print(Fore.CYAN + """
╔═══════════════════════════════════════╗
║    SOCP Simple Client (No Crypto)     ║
╚═══════════════════════════════════════╝
        """)
        
        # Get connection details
        host = await aioconsole.ainput("Server host (default: localhost): ")
        if not host:
            host = "localhost"
        
        port_str = await aioconsole.ainput("Server port (default: 8001): ")
        port = int(port_str) if port_str else 8001
        
        self.user_id = await aioconsole.ainput("Username: ")
        if not self.user_id:
            self.user_id = f"user_{uuid.uuid4().hex[:8]}"
            print(Fore.GREEN + f"Generated username: {self.user_id}")
        
        # Connect
        uri = f"ws://{host}:{port}"
        print(Fore.YELLOW + f"Connecting to {uri}...")
        
        try:
            self.websocket = await websockets.connect(uri)
            
            # Send USER_HELLO
            hello = {
                "type": "USER_HELLO",
                "from": self.user_id,
                "to": "server",
                "ts": int(time.time() * 1000),
                "payload": {
                    "client": "simple-cli-v1",
                    "pubkey": "dummy_key",
                    "enc_pubkey": "dummy_key"
                },
                "sig": ""
            }
            
            await self.websocket.send(json.dumps(hello))
            
            self.connected = True
            print(Fore.GREEN + f"Connected as {self.user_id}!")
            print(Fore.CYAN + "\nCommands: /tell <user> <msg>, /all <msg>, /quit\n")
            
            # Start receiver
            asyncio.create_task(self.receive_messages())
            
            # Run input loop
            await self.run()
            
        except Exception as e:
            print(Fore.RED + f"Failed to connect: {e}")
    
    async def run(self):
        """Main input loop"""
        while self.running and self.connected:
            try:
                user_input = await aioconsole.ainput("> ")
                
                if not user_input:
                    continue
                
                if user_input == "/quit":
                    self.running = False
                    
                elif user_input.startswith("/tell "):
                    parts = user_input.split(maxsplit=2)
                    if len(parts) < 3:
                        print(Fore.RED + "Usage: /tell <user> <message>")
                    else:
                        await self.send_direct_message(parts[1], parts[2])
                        
                elif user_input.startswith("/all "):
                    message = user_input[5:]
                    await self.send_public_message(message)
                    
                else:
                    print(Fore.YELLOW + "Unknown command. Use /tell, /all, or /quit")
                    
            except Exception as e:
                print(Fore.RED + f"Error: {e}")
    
    async def send_direct_message(self, recipient: str, message: str):
        """Send direct message (simplified - just base64 encode)"""
        import base64
        
        
        encoded = base64.b64encode(message.encode()).decode()
        
        msg = {
            "type": "MSG_DIRECT",
            "from": self.user_id,
            "to": recipient,
            "ts": int(time.time() * 1000),
            "payload": {
                "ciphertext": encoded,
                "sender_pub": "dummy_key",
                "content_sig": "dummy_sig",
                "plaintext": message  # Include plaintext for testing
            },
            "sig": ""
        }
        
        await self.websocket.send(json.dumps(msg))
        print(Fore.GREEN + f"[To {recipient}]: {message}")
    
    async def send_public_message(self, message: str):
        """Send public message"""
        import base64
        
        encoded = base64.b64encode(message.encode()).decode()
        
        msg = {
            "type": "MSG_PUBLIC_CHANNEL",
            "from": self.user_id,
            "to": "public",
            "ts": int(time.time() * 1000),
            "payload": {
                "ciphertext": encoded,
                "sender_pub": "dummy_key",
                "content_sig": "dummy_sig",
                "plaintext": message
            },
            "sig": ""
        }
        
        await self.websocket.send(json.dumps(msg))
        print(Fore.CYAN + f"[Public]: {message}")
    
    async def receive_messages(self):
        """Receive messages"""
        try:
            async for message in self.websocket:
                msg = json.loads(message)
                
                if msg.get("type") == "USER_DELIVER":
                    payload = msg["payload"]
                    sender = payload.get("sender", "Unknown")
                    
                    # Try to get plaintext first (for testing)
                    plaintext = payload.get("plaintext")
                    
                    if plaintext:
                        print(Fore.MAGENTA + f"\n[From {sender}]: {plaintext}")
                    else:
                        # Try to decode base64
                        try:
                            import base64
                            ciphertext = payload.get("ciphertext", "")
                            decoded = base64.b64decode(ciphertext).decode()
                            print(Fore.MAGENTA + f"\n[From {sender}]: {decoded}")
                        except:
                            print(Fore.MAGENTA + f"\n[From {sender}]: <encrypted>")
                    
                    print("> ", end="", flush=True)
                    
                elif msg.get("type") == "ERROR":
                    error = msg["payload"]
                    print(Fore.RED + f"\nError: {error['code']} - {error['detail']}")
                    print("> ", end="", flush=True)
                    
        except websockets.exceptions.ConnectionClosed:
            print(Fore.RED + "\nConnection closed")
            self.connected = False
        except Exception as e:
            print(Fore.RED + f"\nError: {e}")

async def main():
    client = SimpleSOCPClient()
    await client.start()

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\nGoodbye!")