"""
SOCP Chat Client
Command-line interface for interacting with SOCP servers
"""

import asyncio
import json
import uuid
import time
import websockets
from websockets.client import WebSocketClientProtocol
import aioconsole
from colorama import Fore, Style, init
import sys
import os
from typing import Optional, Dict
import getpass

from client.crypto_client import ClientCrypto
from common.constants import MessageType, ErrorCode

# Initialize colorama for colored output
init(autoreset=True)

class SOCPClient:
    def __init__(self):
        self.user_id = None
        self.websocket: Optional[WebSocketClientProtocol] = None
        self.crypto = ClientCrypto()
        self.connected = False
        self.running = True
        
        # Store other users' public keys
        self.user_keys: Dict[str, str] = {}
        
        # Current server connection
        self.server_host = None
        self.server_port = None
        
    async def start(self):
        """Start the client"""
        print(Fore.CYAN + """
╔═══════════════════════════════════════╗
║        SOCP Secure Chat Client        ║
╚═══════════════════════════════════════╝
        """)
        
        # Get connection details
        await self.get_connection_details()
        
        # Connect to server
        await self.connect()
        
        # Run client
        if self.connected:
            await self.run()
    
    async def get_connection_details(self):
        """Get server connection details from user"""
        print(Fore.YELLOW + "Enter server details:")
        
        self.server_host = await aioconsole.ainput("Server host (default: localhost): ")
        if not self.server_host:
            self.server_host = "localhost"
        
        port_str = await aioconsole.ainput("Server port (default: 8001): ")
        self.server_port = int(port_str) if port_str else 8001
        
        # Get or generate user ID
        self.user_id = await aioconsole.ainput("Username (leave empty for new user): ")
        if not self.user_id:
            self.user_id = f"user_{uuid.uuid4().hex[:8]}"
            print(Fore.GREEN + f"Generated username: {self.user_id}")
        
        # Generate keys
        print(Fore.YELLOW + "Generating RSA-4096 keys...")
        self.crypto.generate_keys()
        print(Fore.GREEN + "Keys generated successfully!")
    
    async def connect(self):
        """Connect to SOCP server"""
        try:
            uri = f"ws://{self.server_host}:{self.server_port}"
            print(Fore.YELLOW + f"Connecting to {uri}...")
            
            self.websocket = await websockets.connect(uri)
            
            # Send USER_HELLO
            hello = {
                "type": MessageType.USER_HELLO.value,
                "from": self.user_id,
                "to": "server",
                "ts": int(time.time() * 1000),
                "payload": {
                    "client": "cli-v1",
                    "pubkey": self.crypto.get_public_key(),
                    "enc_pubkey": self.crypto.get_public_key()
                },
                "sig": ""
            }
            
            await self.websocket.send(json.dumps(hello))
            
            self.connected = True
            print(Fore.GREEN + f"Connected as {self.user_id}!")
            print(Fore.CYAN + "\nAvailable commands:")
            print("  /list              - List online users")
            print("  /tell <user> <msg> - Send direct message")
            print("  /all <msg>         - Send to public channel")
            print("  /file <user> <path>- Send file")
            print("  /help              - Show this help")
            print("  /quit              - Exit client\n")
            
            # Start message receiver
            asyncio.create_task(self.receive_messages())
            
        except Exception as e:
            print(Fore.RED + f"Failed to connect: {e}")
            self.connected = False
    
    async def run(self):
        """Main client loop"""
        while self.running and self.connected:
            try:
                # Get user input
                user_input = await aioconsole.ainput("> ")
                
                if not user_input:
                    continue
                
                # Process command
                if user_input.startswith("/"):
                    await self.process_command(user_input)
                else:
                    # Send as public message
                    await self.send_public_message(user_input)
                    
            except KeyboardInterrupt:
                print(Fore.YELLOW + "\nShutting down...")
                self.running = False
            except Exception as e:
                print(Fore.RED + f"Error: {e}")
    
    async def process_command(self, command: str):
        """Process user commands"""
        parts = command.split(maxsplit=2)
        cmd = parts[0].lower()
        
        if cmd == "/quit":
            self.running = False
            print(Fore.YELLOW + "Goodbye!")
            
        elif cmd == "/help":
            print(Fore.CYAN + "\nAvailable commands:")
            print("  /list              - List online users")
            print("  /tell <user> <msg> - Send direct message")
            print("  /all <msg>         - Send to public channel")
            print("  /file <user> <path>- Send file")
            print("  /help              - Show this help")
            print("  /quit              - Exit client\n")
            
        elif cmd == "/list":
            await self.request_user_list()
            
        elif cmd == "/tell":
            if len(parts) < 3:
                print(Fore.RED + "Usage: /tell <user> <message>")
            else:
                recipient = parts[1]
                message = parts[2]
                await self.send_direct_message(recipient, message)
                
        elif cmd == "/all":
            if len(parts) < 2:
                print(Fore.RED + "Usage: /all <message>")
            else:
                message = command[5:]  # Everything after "/all "
                await self.send_public_message(message)
                
        elif cmd == "/file":
            if len(parts) < 3:
                print(Fore.RED + "Usage: /file <user> <filepath>")
            else:
                recipient = parts[1]
                filepath = parts[2]
                await self.send_file(recipient, filepath)
                
        else:
            print(Fore.RED + f"Unknown command: {cmd}")
    
    async def send_direct_message(self, recipient: str, message: str):
        """Send encrypted direct message"""
        
        
        
        ciphertext = self.crypto.encrypt_message(message, self.crypto.get_public_key())
        
        # Create message
        msg = {
            "type": MessageType.MSG_DIRECT.value,
            "from": self.user_id,
            "to": recipient,
            "ts": int(time.time() * 1000),
            "payload": {
                "ciphertext": ciphertext,
                "sender_pub": self.crypto.get_public_key(),
                "content_sig": self.crypto.sign_content(
                    ciphertext, self.user_id, recipient, int(time.time() * 1000)
                )
            },
            "sig": ""
        }
        
        await self.websocket.send(json.dumps(msg))
        print(Fore.GREEN + f"[DM to {recipient}]: {message}")
    
    async def send_public_message(self, message: str):
        """Send message to public channel"""
        # Encrypt for public channel (would use channel key)
        ciphertext = self.crypto.encrypt_message(message, self.crypto.get_public_key())
        
        msg = {
            "type": MessageType.MSG_PUBLIC_CHANNEL.value,
            "from": self.user_id,
            "to": "public",
            "ts": int(time.time() * 1000),
            "payload": {
                "ciphertext": ciphertext,
                "sender_pub": self.crypto.get_public_key(),
                "content_sig": self.crypto.sign_content(
                    ciphertext, self.user_id, "public", int(time.time() * 1000)
                )
            },
            "sig": ""
        }
        
        await self.websocket.send(json.dumps(msg))
        print(Fore.CYAN + f"[Public]: {message}")
    
    async def send_file(self, recipient: str, filepath: str):
        """Send file to user"""
        try:
            if not os.path.exists(filepath):
                print(Fore.RED + f"File not found: {filepath}")
                return
            
            file_size = os.path.getsize(filepath)
            file_name = os.path.basename(filepath)
            
            # Send file start
            file_id = str(uuid.uuid4())
            start_msg = {
                "type": MessageType.FILE_START.value,
                "from": self.user_id,
                "to": recipient,
                "ts": int(time.time() * 1000),
                "payload": {
                    "file_id": file_id,
                    "name": file_name,
                    "size": file_size,
                    "sha256": "",  # Would compute actual hash
                    "mode": "dm"
                },
                "sig": ""
            }
            
            await self.websocket.send(json.dumps(start_msg))
            
            # Send file chunks 
            chunk_size = 4096
            with open(filepath, 'rb') as f:
                chunk_index = 0
                while True:
                    chunk = f.read(chunk_size)
                    if not chunk:
                        break
                    
                    # Send chunk
                    chunk_msg = {
                        "type": MessageType.FILE_CHUNK.value,
                        "from": self.user_id,
                        "to": recipient,
                        "ts": int(time.time() * 1000),
                        "payload": {
                            "file_id": file_id,
                            "index": chunk_index,
                            "ciphertext": chunk.hex()  # Would encrypt
                        },
                        "sig": ""
                    }
                    
                    await self.websocket.send(json.dumps(chunk_msg))
                    chunk_index += 1
            
            # Send file end
            end_msg = {
                "type": MessageType.FILE_END.value,
                "from": self.user_id,
                "to": recipient,
                "ts": int(time.time() * 1000),
                "payload": {
                    "file_id": file_id
                },
                "sig": ""
            }
            
            await self.websocket.send(json.dumps(end_msg))
            print(Fore.GREEN + f"File {file_name} sent to {recipient}")
            
        except Exception as e:
            print(Fore.RED + f"Error sending file: {e}")
    
    async def request_user_list(self):
        """Request list of online users"""
       
        print(Fore.YELLOW + "Requesting user list...")
        
    
    async def receive_messages(self):
        """Receive and process messages from server"""
        try:
            async for message in self.websocket:
                msg = json.loads(message)
                await self.handle_message(msg)
        except websockets.exceptions.ConnectionClosed:
            print(Fore.RED + "Connection closed by server")
            self.connected = False
        except Exception as e:
            print(Fore.RED + f"Error receiving message: {e}")
    
    async def handle_message(self, msg: dict):
        """Handle received message"""
        msg_type = msg.get("type")
        
        if msg_type == MessageType.USER_DELIVER.value:
            
            payload = msg["payload"]
            sender = payload.get("sender", "Unknown")
            
            try:
                
                ciphertext = payload.get("ciphertext", "")
                if ciphertext:
                    
                    decrypted = f"[Encrypted message from {sender}]"
                    
                    # TODO: Actual decryption would be:
                    # decrypted = self.crypto.decrypt_message(ciphertext)
                    
                    print(Fore.MAGENTA + f"\n[DM from {sender}]: {decrypted}")
                else:
                    print(Fore.MAGENTA + f"\n[DM from {sender}]: <no content>")
            except Exception as e:
                print(Fore.MAGENTA + f"\n[DM from {sender}]: <decryption failed: {e}>")
            
            print("> ", end="", flush=True)
            
        elif msg_type == MessageType.ERROR.value:
            error_code = msg["payload"]["code"]
            detail = msg["payload"]["detail"]
            print(Fore.RED + f"\nError: {error_code} - {detail}")
            print("> ", end="", flush=True)
            
        elif msg_type == MessageType.USER_ADVERTISE.value:
            user_id = msg["payload"]["user_id"]
            print(Fore.YELLOW + f"\n{user_id} joined the network")
            print("> ", end="", flush=True)
            
        elif msg_type == MessageType.USER_REMOVE.value:
            user_id = msg["payload"]["user_id"]
            print(Fore.YELLOW + f"\n{user_id} left the network")
            print("> ", end="", flush=True)
    
    async def cleanup(self):
        """Clean up resources"""
        if self.websocket:
            await self.websocket.close()

async def main():
    """Main entry point"""
    client = SOCPClient()
    try:
        await client.start()
    finally:
        await client.cleanup()

if __name__ == "__main__":
    asyncio.run(main())