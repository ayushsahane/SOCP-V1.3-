#!/usr/bin/env python3
"""
SOCP Secure Client with Full Encryption and File Transfer
"""

import asyncio
import json
import uuid
import time
import websockets
import aioconsole
from colorama import Fore, Style, init
import base64
import os
import hashlib
from typing import Dict, Optional

import sys
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from key_exchange import KeyManager, KeyExchangeProtocol

# Initialize colorama
init(autoreset=True)

class SecureSOCPClient:
    def __init__(self):
        self.user_id = None
        self.websocket = None
        self.connected = False
        self.running = True
        
        # Key management
        self.key_manager = KeyManager()
        
        # Track users we're waiting for keys from
        self.pending_messages: Dict[str, list] = {}
        
        # File transfer tracking
        self.incoming_files: Dict[str, dict] = {}
        self.download_dir = "downloads"
        
        os.makedirs(self.download_dir, exist_ok=True)
        
    async def start(self):
        """Start the client"""
        print(Fore.CYAN + """
╔═══════════════════════════════════════╗
║      SOCP Secure Chat Client v2       ║
║    With Encryption & File Transfer    ║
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
        
        # Generate keypair
        print(Fore.YELLOW + "Generating RSA-4096 keypair...")
        self.key_manager.generate_keypair()
        print(Fore.GREEN + "✓ Keypair generated")
        
        # Connect
        uri = f"ws://{host}:{port}"
        print(Fore.YELLOW + f"Connecting to {uri}...")
        
        try:
            self.websocket = await websockets.connect(uri)
            
            # Send USER_HELLO with our public key
            hello = {
                "type": "USER_HELLO",
                "from": self.user_id,
                "to": "server",
                "ts": int(time.time() * 1000),
                "payload": {
                    "client": "secure-cli-v2",
                    "pubkey": self.key_manager.get_public_key_b64(),
                    "enc_pubkey": self.key_manager.get_public_key_b64()
                },
                "sig": ""
            }
            
            await self.websocket.send(json.dumps(hello))
            
            self.connected = True
            print(Fore.GREEN + f"✓ Connected as {self.user_id}")
            
            # Announce our public key to the network
            await self.announce_public_key()
            
            print(Fore.CYAN + "\n=== Commands ===")
            print("  /tell <user> <msg>  - Send encrypted DM")
            print("  /file <user> <path> - Send file to user")
            print("  /all <msg>          - Send to public channel")
            print("  /list               - List all online users")
            print("  /keys               - Show known public keys")
            print("  /request <user>     - Request user's public key")
            print("  /help               - Show commands")
            print("  /quit               - Exit\n")
            
            # Start receiver
            asyncio.create_task(self.receive_messages())
            
            # Run input loop
            await self.run()
            
        except Exception as e:
            print(Fore.RED + f"Failed to connect: {e}")
    
    async def announce_public_key(self):
        """Broadcast our public key to the network"""
        try:
            announce = {
                "type": "KEY_ANNOUNCE",
                "from": self.user_id,
                "to": "*",
                "ts": int(time.time() * 1000),
                "payload": {
                    "user_id": self.user_id,
                    "public_key": self.key_manager.get_public_key_b64()
                },
                "sig": ""
            }

            if self.websocket and self.websocket.open:
                await self.websocket.send(json.dumps(announce))
                print(Fore.YELLOW + "✓ Public key announced to network")
        except Exception as e:
            print(Fore.RED + f"Error announcing key: {e}")

    async def request_public_key(self, target_user: str):
        """Request a specific user's public key"""
        try:
            request = {
                "type": "KEY_REQUEST",
                "from": self.user_id,
                "to": "*",
                "ts": int(time.time() * 1000),
                "payload": {
                    "requested_user": target_user
                },
                "sig": ""
            }
        
            if self.websocket and self.websocket.open:
                await self.websocket.send(json.dumps(request))
                print(Fore.YELLOW + f"Requesting public key for {target_user}...")
        
        except Exception as e:
            print(Fore.RED + f"Error requesting key: {e}")
    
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
                        await self.send_encrypted_message(parts[1], parts[2])
                
                elif user_input.startswith("/file "):
                    parts = user_input.split(maxsplit=2)
                    if len(parts) < 3:
                        print(Fore.RED + "Usage: /file <user> <filepath>")
                    else:
                        await self.send_file(parts[1], parts[2])
                        
                elif user_input.startswith("/all "):
                    message = user_input[5:]
                    await self.send_public_message(message)
                
                elif user_input == "/list":
                    await self.request_user_list()
                    
                elif user_input == "/keys":
                    self.show_known_keys()
                    
                elif user_input.startswith("/request "):
                    parts = user_input.split()
                    if len(parts) < 2:
                        print(Fore.RED + "Usage: /request <user>")
                    else:
                        await self.request_public_key(parts[1])
                        
                elif user_input == "/help":
                    print(Fore.CYAN + "\n=== Commands ===")
                    print("  /tell <user> <msg>  - Send encrypted DM")
                    print("  /file <user> <path> - Send file to user")
                    print("  /all <msg>          - Send to public channel")
                    print("  /list               - List all online users")
                    print("  /keys               - Show known public keys")
                    print("  /request <user>     - Request user's public key")
                    print("  /help               - Show commands")
                    print("  /quit               - Exit\n")
                    
                else:
                    print(Fore.YELLOW + "Unknown command. Type /help for commands")
                    
            except Exception as e:
                print(Fore.RED + f"Error: {e}")
    
    async def send_encrypted_message(self, recipient: str, message: str):
        """Send properly encrypted direct message"""
        
        if recipient not in self.key_manager.user_keys:
            print(Fore.YELLOW + f"Don't have public key for {recipient}, requesting...")
            await self.request_public_key(recipient)
            
            if recipient not in self.pending_messages:
                self.pending_messages[recipient] = []
            self.pending_messages[recipient].append(message)
            return
        
        encrypted = self.key_manager.encrypt_for_user(message, recipient)
        if not encrypted:
            print(Fore.RED + f"Failed to encrypt message for {recipient}")
            return
        
        signature = self.key_manager.sign_message(encrypted)
        
        msg = {
            "type": "MSG_DIRECT",
            "from": self.user_id,
            "to": recipient,
            "ts": int(time.time() * 1000),
            "payload": {
                "ciphertext": encrypted,
                "sender": self.user_id,
                "sender_pub": self.key_manager.get_public_key_b64(),
                "content_sig": signature
            },
            "sig": ""
        }
        
        await self.websocket.send(json.dumps(msg))
        print(Fore.GREEN + f"[To {recipient}]: {message} " + Fore.YELLOW + "(encrypted)")
    
    async def send_file(self, recipient: str, filepath: str):
        """Send file to user with encryption"""
        
        if not os.path.exists(filepath):
            print(Fore.RED + f"File not found: {filepath}")
            return
        
        if recipient not in self.key_manager.user_keys:
            print(Fore.YELLOW + f"Don't have public key for {recipient}, requesting...")
            await self.request_public_key(recipient)
            print(Fore.RED + "Please try sending the file again after receiving the key.")
            return
        
        try:
            file_size = os.path.getsize(filepath)
            file_name = os.path.basename(filepath)
            file_id = str(uuid.uuid4())
            
            print(Fore.YELLOW + f"Sending file: {file_name} ({file_size} bytes)")
            
            sha256_hash = hashlib.sha256()
            with open(filepath, 'rb') as f:
                for byte_block in iter(lambda: f.read(4096), b""):
                    sha256_hash.update(byte_block)
            file_hash = sha256_hash.hexdigest()
            
            start_msg = {
                "type": "FILE_START",
                "from": self.user_id,
                "to": recipient,
                "ts": int(time.time() * 1000),
                "payload": {
                    "file_id": file_id,
                    "name": file_name,
                    "size": file_size,
                    "sha256": file_hash,
                    "mode": "dm"
                },
                "sig": ""
            }
            
            await self.websocket.send(json.dumps(start_msg))
            
            chunk_size = 4096
            chunk_index = 0
            
            with open(filepath, 'rb') as f:
                while True:
                    chunk = f.read(chunk_size)
                    if not chunk:
                        break
                    
                    chunk_b64 = base64.b64encode(chunk).decode()
                    encrypted_chunk = self.key_manager.encrypt_for_user(chunk_b64, recipient)
                    
                    if not encrypted_chunk:
                        print(Fore.RED + "Failed to encrypt file chunk")
                        return
                    
                    chunk_msg = {
                        "type": "FILE_CHUNK",
                        "from": self.user_id,
                        "to": recipient,
                        "ts": int(time.time() * 1000),
                        "payload": {
                            "file_id": file_id,
                            "index": chunk_index,
                            "ciphertext": encrypted_chunk
                        },
                        "sig": ""
                    }
                    
                    await self.websocket.send(json.dumps(chunk_msg))
                    chunk_index += 1
                    
                    if chunk_index % 10 == 0:
                        print(Fore.YELLOW + f"Sent {chunk_index} chunks...", end="\r")
            
            end_msg = {
                "type": "FILE_END",
                "from": self.user_id,
                "to": recipient,
                "ts": int(time.time() * 1000),
                "payload": {
                    "file_id": file_id,
                    "sha256": file_hash
                },
                "sig": ""
            }
            
            await self.websocket.send(json.dumps(end_msg))
            print(Fore.GREEN + f"\n✓ File {file_name} sent successfully to {recipient}")
            
        except Exception as e:
            print(Fore.RED + f"Error sending file: {e}")
    
    async def send_public_message(self, message: str):
        """Send message to public channel"""
        encoded = base64.b64encode(message.encode()).decode()
        
        msg = {
            "type": "MSG_PUBLIC_CHANNEL",
            "from": self.user_id,
            "to": "public",
            "ts": int(time.time() * 1000),
            "payload": {
                "ciphertext": encoded,
                "sender_pub": self.key_manager.get_public_key_b64(),
                "content_sig": self.key_manager.sign_message(encoded)
            },
            "sig": ""
        }
        
        await self.websocket.send(json.dumps(msg))
        print(Fore.CYAN + f"[Public]: {message}")
    
    async def request_user_list(self):
        """Request list of all online users from server"""
        try:
            list_request = {
                "type": "USER_LIST_REQUEST",
                "from": self.user_id,
                "to": "server",
                "ts": int(time.time() * 1000),
                "payload": {},
                "sig": ""
            }
            
            await self.websocket.send(json.dumps(list_request))
            print(Fore.YELLOW + "Requesting user list...")
        except Exception as e:
            print(Fore.RED + f"Error requesting user list: {e}")
    
    def show_known_keys(self):
        """Display known public keys"""
        if not self.key_manager.user_keys:
            print(Fore.YELLOW + "No known public keys yet")
        else:
            print(Fore.CYAN + "\n=== Known Public Keys ===")
            for user_id, key in self.key_manager.user_keys.items():
                print(f"  {user_id}: {key[:30]}...")
            print()
    
    async def receive_messages(self):
        """Receive and process messages"""
        try:
            async for message in self.websocket:
                msg = json.loads(message)
                msg_type = msg.get("type")
                
                if msg_type == "USER_DELIVER":
                    await self.handle_encrypted_message(msg)
                    
                elif msg_type == "FILE_START":
                    await self.handle_file_start(msg)
                    
                elif msg_type == "FILE_CHUNK":
                    await self.handle_file_chunk(msg)
                    
                elif msg_type == "FILE_END":
                    await self.handle_file_end(msg)
                    
                elif msg_type == "KEY_ANNOUNCE":
                    await self.handle_key_announce(msg)
                    
                elif msg_type == "KEY_REQUEST":
                    await self.handle_key_request(msg)
                    
                elif msg_type == "KEY_RESPONSE":
                    await self.handle_key_response(msg)
                
                elif msg_type == "USER_LIST_RESPONSE":
                    await self.handle_user_list(msg)
                    
                elif msg_type == "ERROR":
                    error = msg["payload"]
                    print(Fore.RED + f"\nError: {error['code']} - {error.get('detail', '')}")
                    print("> ", end="", flush=True)
                    
                elif msg_type == "USER_ADVERTISE":
                    user_id = msg["payload"]["user_id"]
                    if user_id != self.user_id:
                        print(Fore.YELLOW + f"\n{user_id} joined the network")
                        print("> ", end="", flush=True)
                
                
                    
        except websockets.exceptions.ConnectionClosed:
            print(Fore.RED + "\nConnection closed")
            self.connected = False
        except Exception as e:
            print(Fore.RED + f"\nReceive error: {e}")
    
    async def handle_user_list(self, msg: dict):
        """Handle user list response from server"""
        payload = msg["payload"]
        users = payload.get("users", [])
        
        print(Fore.CYAN + f"\n{'='*50}")
        print(Fore.CYAN + "Online Users:")
        print(Fore.CYAN + f"{'='*50}")
        
        if not users:
            print(Fore.YELLOW + "No other users online")
        else:
            for i, user_info in enumerate(users, 1):
                user_id = user_info.get("user_id", "Unknown")
                server_id = user_info.get("server_id", "Unknown")
                
                if user_id == self.user_id:
                    print(Fore.GREEN + f"  {i}. {user_id} (you) - Server: {server_id[:8]}...")
                else:
                    has_key = "✓" if user_id in self.key_manager.user_keys else "✗"
                    print(Fore.WHITE + f"  {i}. {user_id} [{has_key}] - Server: {server_id[:8]}...")
        
        print(Fore.CYAN + f"{'='*50}")
        print(Fore.YELLOW + f"Total: {len(users)} user(s) online")
        print(Fore.CYAN + f"{'='*50}\n")
        print("> ", end="", flush=True)
    
    async def handle_file_start(self, msg: dict):
        """Handle incoming file transfer start"""
        payload = msg["payload"]
        file_id = payload["file_id"]
        file_name = payload["name"]
        file_size = payload["size"]
        sender = msg["from"]
        
        print(Fore.MAGENTA + f"\n📎 Receiving file from {sender}: {file_name} ({file_size} bytes)")
        
        self.incoming_files[file_id] = {
            "name": file_name,
            "size": file_size,
            "sha256": payload.get("sha256", ""),
            "sender": sender,
            "chunks": {},
            "received_count": 0
        }
        
        print("> ", end="", flush=True)
    
    async def handle_file_chunk(self, msg: dict):
        """Handle incoming file chunk"""
        payload = msg["payload"]
        file_id = payload["file_id"]
        chunk_index = payload["index"]
        encrypted_chunk = payload["ciphertext"]
        
        if file_id not in self.incoming_files:
            return
        
        file_info = self.incoming_files[file_id]
        
        try:
            decrypted_chunk_b64 = self.key_manager.decrypt_message(encrypted_chunk)
            if decrypted_chunk_b64:
                chunk_data = base64.b64decode(decrypted_chunk_b64)
                file_info["chunks"][chunk_index] = chunk_data
                file_info["received_count"] += 1
                
                if file_info["received_count"] % 10 == 0:
                    print(Fore.YELLOW + f"📦 Received {file_info['received_count']} chunks...", end="\r")
        except Exception as e:
            print(Fore.RED + f"\nError decrypting chunk: {e}")
    
    async def handle_file_end(self, msg: dict):
        """Handle file transfer completion"""
        payload = msg["payload"]
        file_id = payload["file_id"]
        
        if file_id not in self.incoming_files:
            return
        
        file_info = self.incoming_files[file_id]
        
        try:
            output_path = os.path.join(self.download_dir, file_info["name"])
            
            base_name, ext = os.path.splitext(output_path)
            counter = 1
            while os.path.exists(output_path):
                output_path = f"{base_name}_{counter}{ext}"
                counter += 1
            
            with open(output_path, 'wb') as f:
                for i in sorted(file_info["chunks"].keys()):
                    f.write(file_info["chunks"][i])
            
            received_hash = payload.get("sha256", "")
            if received_hash:
                sha256_hash = hashlib.sha256()
                with open(output_path, 'rb') as f:
                    for byte_block in iter(lambda: f.read(4096), b""):
                        sha256_hash.update(byte_block)
                computed_hash = sha256_hash.hexdigest()
                
                if computed_hash == received_hash:
                    print(Fore.GREEN + f"\n✓ File received and verified: {output_path}")
                else:
                    print(Fore.RED + f"\n⚠ File received but hash mismatch: {output_path}")
            else:
                print(Fore.GREEN + f"\n✓ File received: {output_path}")
            
            del self.incoming_files[file_id]
            
        except Exception as e:
            print(Fore.RED + f"\nError saving file: {e}")
        
        print("> ", end="", flush=True)
    
    async def handle_encrypted_message(self, msg: dict):
        """Handle received encrypted message"""
        payload = msg["payload"]
        sender = payload.get("sender", "Unknown")
        ciphertext = payload.get("ciphertext", "")
        sender_pub = payload.get("sender_pub", "")
        signature = payload.get("content_sig", "")
        
        if sender_pub and sender not in self.key_manager.user_keys:
            self.key_manager.store_user_key(sender, sender_pub)
            print(Fore.YELLOW + f"\n✓ Stored public key for {sender}")
        
        if sender in self.key_manager.user_keys and signature:
            sig_valid = self.key_manager.verify_signature(ciphertext, signature, sender)
            if not sig_valid:
                print(Fore.RED + f"\n⚠ Invalid signature from {sender}")
        
        if ciphertext:
            decrypted = self.key_manager.decrypt_message(ciphertext)
            if decrypted:
                print(Fore.MAGENTA + f"\n[From {sender}]: {decrypted}")
            else:
                try:
                    decoded = base64.b64decode(ciphertext).decode()
                    print(Fore.MAGENTA + f"\n[From {sender}]: {decoded}")
                except:
                    print(Fore.MAGENTA + f"\n[From {sender}]: <unable to decrypt>")
        
        print("> ", end="", flush=True)
    
    async def handle_key_announce(self, msg: dict):
        """Handle KEY_ANNOUNCE message"""
        payload = msg["payload"]
        user_id = payload.get("user_id")
        public_key = payload.get("public_key")
        
        if user_id and public_key and user_id != self.user_id:
            self.key_manager.store_user_key(user_id, public_key)
            print(Fore.GREEN + f"\n✓ Received public key for {user_id}")
            
            if user_id in self.pending_messages:
                print(Fore.YELLOW + f"Sending {len(self.pending_messages[user_id])} pending messages to {user_id}")
                for pending_msg in self.pending_messages[user_id]:
                    await self.send_encrypted_message(user_id, pending_msg)
                del self.pending_messages[user_id]
            
            print("> ", end="", flush=True)
    
    async def handle_key_request(self, msg: dict):
        """Handle KEY_REQUEST - respond with requested key if we have it"""
        payload = msg["payload"]
        requested_user = payload.get("requested_user")
        requester = msg.get("from")
        
        if requested_user == self.user_id:
            response = {
                "type": "KEY_RESPONSE",
                "from": self.user_id,
                "to": requester,
                "ts": int(time.time() * 1000),
                "payload": {
                    "user_id": self.user_id,
                    "public_key": self.key_manager.get_public_key_b64()
                },
                "sig": ""
            }
            await self.websocket.send(json.dumps(response))
            
        elif requested_user in self.key_manager.user_keys:
            response = {
                "type": "KEY_RESPONSE",
                "from": self.user_id,
                "to": requester,
                "ts": int(time.time() * 1000),
                "payload": {
                    "user_id": requested_user,
                    "public_key": self.key_manager.user_keys[requested_user]
                },
                "sig": ""
            }
            await self.websocket.send(json.dumps(response))
    
    async def handle_key_response(self, msg: dict):
        """Handle KEY_RESPONSE with requested public key"""
        payload = msg["payload"]
        user_id = payload.get("user_id")
        public_key = payload.get("public_key")
        
        if user_id and public_key and user_id != self.user_id:
            self.key_manager.store_user_key(user_id, public_key)
            print(Fore.GREEN + f"\n✓ Received public key for {user_id} (via response)")
            
            if user_id in self.pending_messages:
                for pending_msg in self.pending_messages[user_id]:
                    await self.send_encrypted_message(user_id, pending_msg)
                del self.pending_messages[user_id]
            
            print("> ", end="", flush=True)

async def main():
    client = SecureSOCPClient()
    await client.start()

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\nGoodbye!")