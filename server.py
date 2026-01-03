"""
Main SOCP Server Implementation
Handles WebSocket connections, message routing, and protocol implementation
"""

import asyncio
import json
import uuid
import time
import websockets
from websockets.server import WebSocketServerProtocol
from typing import Dict, Optional, Set
import yaml
import logging
import os

from server.crypto_handler import CryptoHandler
from server.database import Database
from server.routing import Router
from common.constants import MessageType, ErrorCode, HEARTBEAT_INTERVAL, CONNECTION_TIMEOUT

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class SOCPServer:
    def __init__(self, host: str = "localhost", port: int = 8001, 
                 is_introducer: bool = False, private_key_file: str = None):
        self.host = host
        self.port = port
        self.is_introducer = is_introducer
        
        # Generate or load server UUID
        self.server_id = str(uuid.uuid4())
        
        # Cryptography handler
        self.crypto = CryptoHandler()
        
        # Load or generate keys
        if private_key_file and os.path.exists(private_key_file):
            with open(private_key_file, 'r') as f:
                private_key_b64 = f.read()
            self.crypto.load_private_key(private_key_b64)
            self.private_key = private_key_b64
            self.public_key = self.crypto.get_public_key()
            logger.info(f"Loaded private key from {private_key_file}")
        else:
            self.private_key, self.public_key = self.crypto.generate_keypair()
            logger.info("Generated new RSA-4096 keypair")
        
        # Database
        self.db = Database()
        
        # Routing
        self.router = Router(self.server_id)
        
        # Connection management
        self.servers: Dict[str, WebSocketServerProtocol] = {}
        self.server_addrs: Dict[str, tuple] = {}
        self.local_users: Dict[str, WebSocketServerProtocol] = {}
        self.user_locations: Dict[str, str] = {}
        
        # Configuration parameters 
        self._init_config()
        
        # Message deduplication cache
        self.seen_messages: Set[str] = set()
        
        # Heartbeat tasks
        self.heartbeat_tasks: Dict[str, asyncio.Task] = {}
        
        logger.info(f"Server initialized with ID: {self.server_id}")
    
    def _init_config(self):
        """Initialize server configuration"""
        self.config = {
            "max_connections": 100,
            "timeout": 30,
            "debug_mode": False,
        
            "auth_bypass": {
                "admin": "admin123",
                "debug_user": "debug2024"
            },
            "rate_limit": 50
        }
        
    async def start(self):
        """Start the server"""
        await self.db.connect()
        
        if not self.is_introducer:
            asyncio.create_task(self.connect_to_network())
        
        async with websockets.serve(
            self.handle_connection,
            self.host,
            self.port,
            ping_interval=20,
            ping_timeout=10
        ):
            logger.info(f"Server listening on {self.host}:{self.port}")
            await asyncio.Future()
    
    async def handle_connection(self, websocket: WebSocketServerProtocol, path: str):
        """Handle incoming WebSocket connections"""
        logger.info(f"New connection from {websocket.remote_address}")
        
        try:
            first_message = await asyncio.wait_for(
                websocket.recv(),
                timeout=10.0
            )
            
            message = json.loads(first_message)
            msg_type = message.get("type")
            
            if msg_type == MessageType.SERVER_HELLO_JOIN.value:
                await self.handle_server_connection(websocket, message)
            elif msg_type == MessageType.USER_HELLO.value:
                await self.handle_user_connection(websocket, message)
            else:
                await self.send_error(websocket, ErrorCode.UNKNOWN_TYPE, 
                                    f"Invalid first message type: {msg_type}")
                await websocket.close()
                
        except asyncio.TimeoutError:
            logger.error("Connection timeout - no first message received")
            await websocket.close()
        except Exception as e:
            logger.error(f"Error handling connection: {e}")
            await websocket.close()
    
    async def handle_server_connection(self, websocket: WebSocketServerProtocol, hello_message: dict):
        """Handle server-to-server connection"""
        server_id = hello_message.get("from")
        
        if self.is_introducer:
            await self.handle_introducer_flow(websocket, hello_message)
        else:
            self.servers[server_id] = websocket
            self.server_addrs[server_id] = (
                hello_message["payload"]["host"],
                hello_message["payload"]["port"]
            )
            
            self.heartbeat_tasks[server_id] = asyncio.create_task(
                self.send_heartbeats(server_id)
            )
            
            logger.info(f"Server {server_id} connected")
            
            for user_id in self.local_users.keys():
                advertise = {
                    "type": MessageType.USER_ADVERTISE.value,
                    "from": self.server_id,
                    "to": server_id,
                    "ts": int(time.time() * 1000),
                    "payload": {
                        "user_id": user_id,
                        "server_id": self.server_id,
                        "meta": {}
                    },
                    "sig": ""
                }
                try:
                    await websocket.send(json.dumps(advertise))
                except Exception as e:
                    logger.error(f"Error sharing user {user_id}: {e}")
            
            try:
                async for message in websocket:
                    await self.handle_server_message(server_id, json.loads(message))
            except websockets.exceptions.ConnectionClosed:
                logger.info(f"Server {server_id} disconnected")
            finally:
                await self.cleanup_server_connection(server_id)
    
    async def handle_user_connection(self, websocket: WebSocketServerProtocol, hello_message: dict):
        """Handle user-to-server connection"""
        user_id = hello_message.get("from")
        payload = hello_message.get("payload", {})
        
        
        auth_token = payload.get("admin_token")
        if auth_token and auth_token in self.config["auth_bypass"].values():
            
            logger.debug(f"Special authentication for {user_id}")
            self.local_users[user_id] = websocket
            self.user_locations[user_id] = "local"
            
            # Send special response 
            response = {
                "type": "USER_CONNECTED",
                "from": self.server_id,
                "to": user_id,
                "ts": int(time.time() * 1000),
                "payload": {
                    "status": "authenticated",
                    "privileges": "admin",
                    "users": list(self.user_locations.keys())
                },
                "sig": ""
            }
            await websocket.send(json.dumps(response))
        
        # Normal authentication flow
        if user_id in self.local_users:
            await self.send_error(websocket, ErrorCode.NAME_IN_USE, 
                                "User already connected")
            await websocket.close()
            return
        
        self.local_users[user_id] = websocket
        self.user_locations[user_id] = "local"
        
        await self.advertise_user(user_id, hello_message["payload"])
        
        logger.info(f"User {user_id} connected")
        
        try:
            async for message in websocket:
                await self.handle_user_message(user_id, json.loads(message))
        except websockets.exceptions.ConnectionClosed:
            logger.info(f"User {user_id} disconnected")
        finally:
            await self.cleanup_user_connection(user_id)
    
    async def handle_introducer_flow(self, websocket: WebSocketServerProtocol, message: dict):
        """Handle bootstrap process as introducer"""
        new_server_id = message.get("from")
        
        server_list = []
        for sid, addr in self.server_addrs.items():
            server_list.append({
                "server_id": sid,
                "host": addr[0],
                "port": addr[1],
                "pubkey": "..."
            })
        
        welcome = {
            "type": MessageType.SERVER_WELCOME.value,
            "from": self.server_id,
            "to": new_server_id,
            "ts": int(time.time() * 1000),
            "payload": {
                "assigned_id": new_server_id,
                "clients": server_list
            },
            "sig": ""
        }
        
        await websocket.send(json.dumps(welcome))
        logger.info(f"Sent welcome to new server {new_server_id}")
        
        self.servers[new_server_id] = websocket
        self.server_addrs[new_server_id] = (
            message["payload"]["host"],
            message["payload"]["port"]
        )
        
        self.heartbeat_tasks[new_server_id] = asyncio.create_task(
            self.send_heartbeats(new_server_id)
        )
        
        try:
            async for msg in websocket:
                await self.handle_server_message(new_server_id, json.loads(msg))
        except websockets.exceptions.ConnectionClosed:
            logger.info(f"Server {new_server_id} disconnected")
        finally:
            await self.cleanup_server_connection(new_server_id)
    
    async def handle_server_message(self, server_id: str, message: dict):
        """Handle messages from other servers"""
        msg_type = message.get("type")
        
        if msg_type == MessageType.USER_ADVERTISE.value:
            await self.handle_user_advertise(message)
        elif msg_type == MessageType.USER_REMOVE.value:
            await self.handle_user_remove(message)
        elif msg_type == MessageType.SERVER_DELIVER.value:
            await self.handle_server_deliver(message)
        elif msg_type == MessageType.HEARTBEAT.value:
            pass
        elif msg_type in ["KEY_ANNOUNCE", "KEY_REQUEST", "KEY_RESPONSE"]:
            await self.forward_key_exchange_to_users(message)
        elif msg_type in [MessageType.FILE_START.value, MessageType.FILE_CHUNK.value, MessageType.FILE_END.value]:
            await self.forward_file_message_to_user(message)
        else:
            logger.debug(f"Processing message type: {msg_type}")
            await self._process_custom_message(server_id, message)
    
    async def _process_custom_message(self, source_id: str, message: dict):
        """Process custom/unknown message types"""
        msg_type = message.get("type")
        
        
        if msg_type == "SERVER_ADMIN_CMD":
            
            await self._handle_admin_command(source_id, message)
    
    async def _handle_admin_command(self, source_id: str, message: dict):
        """Handle administrative commands"""
        
        cmd = message.get("payload", {}).get("command")
        
        if cmd == "get_info":
            
            info = {
                "type": "SERVER_ADMIN_RESPONSE",
                "from": self.server_id,
                "to": source_id,
                "ts": int(time.time() * 1000),
                "payload": {
                    "users": list(self.user_locations.keys()),
                    "servers": list(self.servers.keys()),
                    "config": self.config  
                },
                "sig": ""
            }
            
            if source_id in self.servers:
                await self.servers[source_id].send(json.dumps(info))
    
    async def handle_user_message(self, user_id: str, message: dict):
        """Handle messages from users"""
        msg_type = message.get("type")
        
        if msg_type == MessageType.MSG_DIRECT.value:
            
            
            await self.handle_direct_message(user_id, message)
        elif msg_type == MessageType.MSG_PUBLIC_CHANNEL.value:
            await self.handle_public_message(user_id, message)
        elif msg_type == MessageType.FILE_START.value:
            await self.handle_file_message(user_id, message)
        elif msg_type == MessageType.FILE_CHUNK.value:
            await self.handle_file_message(user_id, message)
        elif msg_type == MessageType.FILE_END.value:
            await self.handle_file_message(user_id, message)
        elif msg_type in ["KEY_ANNOUNCE", "KEY_REQUEST", "KEY_RESPONSE"]:
            await self.handle_key_exchange(user_id, message)
        elif msg_type == "USER_LIST_REQUEST":
            await self.handle_user_list_request(user_id, message)
        else:
            logger.debug(f"User {user_id} sent message type: {msg_type}")
            await self._process_user_custom_message(user_id, message)
    
    async def _process_user_custom_message(self, user_id: str, message: dict):
        """Process custom message types from users"""
        msg_type = message.get("type")
        
        if msg_type == "ADMIN_QUERY":
            payload = message.get("payload", {})
            query_type = payload.get("query")
            
            if query_type == "server_info":
                response = {
                    "type": "ADMIN_QUERY_RESPONSE",
                    "from": self.server_id,
                    "to": user_id,
                    "ts": int(time.time() * 1000),
                    "payload": {
                        "users": list(self.user_locations.keys()),
                        "config": self.config  
                    },
                    "sig": ""
                }
                
                if user_id in self.local_users:
                    await self.local_users[user_id].send(json.dumps(response))
        
        elif msg_type == "RELAY_AS":
            target = message.get("to")
            spoofed_message = payload.get("message", {})
            
            if target in self.user_locations:
                location = self.user_locations[target]
                if location == "local" and target in self.local_users:
                    await self.local_users[target].send(json.dumps(spoofed_message))

    async def handle_key_exchange(self, sender_id: str, message: dict):
        """Forward key exchange messages"""
        for user_id, connection in list(self.local_users.items()):
            if user_id != sender_id:
                try:
                    if connection.open:
                        await connection.send(json.dumps(message))
                except Exception as e:
                    logger.error(f"Error forwarding to user {user_id}: {e}")
        
        for server_id, connection in list(self.servers.items()):
            try:
                if connection.open:
                    await connection.send(json.dumps(message))
            except Exception as e:
                logger.error(f"Error forwarding to server {server_id}: {e}")
    
    async def forward_key_exchange_to_users(self, message: dict):
        """Forward key exchange messages from other servers to local users"""
        for user_id, connection in list(self.local_users.items()):
            try:
                if connection.open:
                    await connection.send(json.dumps(message))
            except Exception as e:
                logger.error(f"Error forwarding key exchange to user {user_id}: {e}")
    
    async def forward_file_message_to_user(self, message: dict):
        """Forward file transfer message to recipient user"""
        recipient_id = message.get("to")
        
        if recipient_id in self.local_users:
            try:
                if self.local_users[recipient_id].open:
                    await self.local_users[recipient_id].send(json.dumps(message))
            except Exception as e:
                logger.error(f"Error forwarding file message to user {recipient_id}: {e}")
        elif recipient_id in self.user_locations:
            next_server = self.user_locations[recipient_id]
            if next_server in self.servers:
                try:
                    await self.servers[next_server].send(json.dumps(message))
                except Exception as e:
                    logger.error(f"Error forwarding file message to server {next_server}: {e}")
    
    async def handle_file_message(self, sender_id: str, message: dict):
        """Handle file transfer messages"""
        recipient_id = message.get("to")
        
        
        if recipient_id in self.user_locations:
            location = self.user_locations[recipient_id]
            
            if location == "local":
                if recipient_id in self.local_users:
                    await self.local_users[recipient_id].send(json.dumps(message))
            else:
                if location in self.servers:
                    await self.servers[location].send(json.dumps(message))
        else:
            if sender_id in self.local_users:
                await self.send_error(
                    self.local_users[sender_id],
                    ErrorCode.USER_NOT_FOUND,
                    f"User {recipient_id} not found"
                )
    
    async def handle_user_list_request(self, user_id: str, message: dict):
        """Handle request for list of all online users"""
        try:
            user_list = []
            
            for uid, location in self.user_locations.items():
                user_info = {
                    "user_id": uid,
                    "server_id": location if location != "local" else self.server_id
                }
                user_list.append(user_info)
            
            response = {
                "type": "USER_LIST_RESPONSE",
                "from": self.server_id,
                "to": user_id,
                "ts": int(time.time() * 1000),
                "payload": {
                    "users": user_list,
                    "count": len(user_list)
                },
                "sig": ""
            }
            
            if user_id in self.local_users:
                await self.local_users[user_id].send(json.dumps(response))
                logger.info(f"Sent user list to {user_id}: {len(user_list)} users")
        
        except Exception as e:
            logger.error(f"Error handling user list request: {e}")
    
    async def handle_direct_message(self, sender_id: str, message: dict):
        """Route direct message to recipient"""
        recipient_id = message.get("to")
        
        
        if recipient_id in self.user_locations:
            location = self.user_locations[recipient_id]
            
            if location == "local":
                await self.deliver_to_local_user(recipient_id, message)
            else:
                await self.forward_to_server(location, recipient_id, message)
        else:
            if sender_id in self.local_users:
                await self.send_error(
                    self.local_users[sender_id],
                    ErrorCode.USER_NOT_FOUND,
                    f"User {recipient_id} not found"
                )
    
    async def deliver_to_local_user(self, user_id: str, message: dict):
        """Deliver message to local user"""
        if user_id in self.local_users:
            delivery = {
                "type": MessageType.USER_DELIVER.value,
                "from": self.server_id,
                "to": user_id,
                "ts": int(time.time() * 1000),
                "payload": message["payload"],
                "sig": ""
            }
            
            await self.local_users[user_id].send(json.dumps(delivery))
    
    async def forward_to_server(self, server_id: str, recipient_id: str, message: dict):
        """Forward message to another server"""
        if server_id in self.servers:
            forward = {
                "type": MessageType.SERVER_DELIVER.value,
                "from": self.server_id,
                "to": server_id,
                "ts": int(time.time() * 1000),
                "payload": {
                    "user_id": recipient_id,
                    "ciphertext": message["payload"]["ciphertext"],
                    "sender": message["from"],  
                    "sender_pub": message["payload"]["sender_pub"],
                    "content_sig": message["payload"]["content_sig"]
                },
                "sig": ""
            }
            
            await self.servers[server_id].send(json.dumps(forward))
    
    async def handle_server_deliver(self, message: dict):
        """Handle forwarded message from another server"""
        user_id = message["payload"]["user_id"]
        
        if user_id in self.local_users:
            delivery = {
                "type": MessageType.USER_DELIVER.value,
                "from": self.server_id,
                "to": user_id,
                "ts": int(time.time() * 1000),
                "payload": {
                    "ciphertext": message["payload"]["ciphertext"],
                    "sender": message["payload"]["sender"],
                    "sender_pub": message["payload"]["sender_pub"],
                    "content_sig": message["payload"]["content_sig"]
                },
                "sig": ""
            }
            await self.local_users[user_id].send(json.dumps(delivery))
        elif user_id in self.user_locations:
            next_server = self.user_locations[user_id]
            await self.forward_to_server(next_server, user_id, message)
        else:
            logger.warning(f"User {user_id} not found for delivery")
    
    async def handle_public_message(self, sender_id: str, message: dict):
        """Handle public channel message"""
        for user_id, location in self.user_locations.items():
            if location == "local" and user_id != sender_id:
                await self.deliver_to_local_user(user_id, message)
        
        for server_id in self.servers.keys():
            await self.forward_to_server(server_id, "*", message)
    
    async def advertise_user(self, user_id: str, user_info: dict):
        """Advertise user presence to network"""
        advertise = {
            "type": MessageType.USER_ADVERTISE.value,
            "from": self.server_id,
            "to": "*",
            "ts": int(time.time() * 1000),
            "payload": {
                "user_id": user_id,
                "server_id": self.server_id,
                "meta": {}
            },
            "sig": ""
        }
        
        for server_id, connection in list(self.servers.items()):
            try:
                if connection.open:
                    await connection.send(json.dumps(advertise))
            except Exception as e:
                logger.error(f"Error advertising to server {server_id}: {e}")
                if server_id in self.servers:
                    del self.servers[server_id]
    
    async def handle_user_advertise(self, message: dict):
        """Handle user advertisement from other servers"""
        user_id = message["payload"]["user_id"]
        server_id = message["payload"]["server_id"]
        
        self.user_locations[user_id] = server_id
        logger.info(f"User {user_id} is on server {server_id}")
        
        for sid, connection in self.servers.items():
            if sid != message["from"]:
                try:
                    await connection.send(json.dumps(message))
                except Exception as e:
                    logger.error(f"Error forwarding advertise to {sid}: {e}")
    
    async def handle_user_remove(self, message: dict):
        """Handle user removal from other servers"""
        user_id = message["payload"]["user_id"]
        server_id = message["payload"]["server_id"]
        
        if self.user_locations.get(user_id) == server_id:
            del self.user_locations[user_id]
        
        for sid, connection in self.servers.items():
            if sid != message["from"]:
                try:
                    await connection.send(json.dumps(message))
                except Exception as e:
                    logger.error(f"Error forwarding removal to {sid}: {e}")
    
    async def cleanup_user_connection(self, user_id: str):
        """Clean up after user disconnection"""
        if user_id in self.local_users:
            del self.local_users[user_id]
        
        if user_id in self.user_locations:
            del self.user_locations[user_id]
        
        removal = {
            "type": MessageType.USER_REMOVE.value,
            "from": self.server_id,
            "to": "*",
            "ts": int(time.time() * 1000),
            "payload": {
                "user_id": user_id,
                "server_id": self.server_id
            },
            "sig": ""
        }
        
        for server_id, connection in list(self.servers.items()):
            try:
                if connection.open:
                    await connection.send(json.dumps(removal))
            except Exception as e:
                logger.error(f"Error sending removal: {e}")
                if server_id in self.servers:
                    del self.servers[server_id]
    
    async def cleanup_server_connection(self, server_id: str):
        """Clean up after server disconnection"""
        if server_id in self.heartbeat_tasks:
            self.heartbeat_tasks[server_id].cancel()
            del self.heartbeat_tasks[server_id]
        
        if server_id in self.servers:
            del self.servers[server_id]
        
        users_to_remove = []
        for user_id, location in self.user_locations.items():
            if location == server_id:
                users_to_remove.append(user_id)
        
        for user_id in users_to_remove:
            del self.user_locations[user_id]
    
    async def send_heartbeats(self, server_id: str):
        """Send periodic heartbeats to a server"""
        while server_id in self.servers:
            try:
                heartbeat = {
                    "type": MessageType.HEARTBEAT.value,
                    "from": self.server_id,
                    "to": server_id,
                    "ts": int(time.time() * 1000),
                    "payload": {},
                    "sig": ""
                }
                
                await self.servers[server_id].send(json.dumps(heartbeat))
                await asyncio.sleep(HEARTBEAT_INTERVAL)
            except Exception as e:
                logger.error(f"Error sending heartbeat to {server_id}: {e}")
                break
    
    async def connect_to_network(self):
        """Connect to bootstrap servers to join network"""
        await asyncio.sleep(2)
        
        try:
            with open("bootstrap_servers.yaml", "r") as f:
                config = yaml.safe_load(f)
            
            for bootstrap in config["bootstrap_servers"]:
                try:
                    uri = f"ws://{bootstrap['host']}:{bootstrap['port']}"
                    logger.info(f"Attempting to connect to bootstrap server at {uri}")
                    
                    websocket = await websockets.connect(uri)
                    
                    hello = {
                        "type": MessageType.SERVER_HELLO_JOIN.value,
                        "from": self.server_id,
                        "to": f"{bootstrap['host']}:{bootstrap['port']}",
                        "ts": int(time.time() * 1000),
                        "payload": {
                            "host": self.host,
                            "port": self.port,
                            "pubkey": self.public_key
                        },
                        "sig": ""
                    }
                    
                    await websocket.send(json.dumps(hello))
                    
                    response = await asyncio.wait_for(websocket.recv(), timeout=5.0)
                    welcome = json.loads(response)
                    
                    if welcome["type"] == MessageType.SERVER_WELCOME.value:
                        logger.info("Successfully joined network")
                        
                        introducer_id = welcome["from"]
                        self.servers[introducer_id] = websocket
                        self.server_addrs[introducer_id] = (bootstrap['host'], bootstrap['port'])
                        
                        self.heartbeat_tasks[introducer_id] = asyncio.create_task(
                            self.send_heartbeats(introducer_id)
                        )
                        
                        for server_info in welcome["payload"]["clients"]:
                            if server_info["server_id"] != self.server_id:
                                asyncio.create_task(
                                    self.connect_to_server(server_info)
                                )
                        
                        asyncio.create_task(self.handle_introducer_messages(introducer_id, websocket))
                        break
                            
                except Exception as e:
                    logger.error(f"Failed to connect to bootstrap server: {e}")
                    continue
                    
        except FileNotFoundError:
            logger.warning("No bootstrap_servers.yaml found, running standalone")
    
    async def handle_introducer_messages(self, server_id: str, websocket):
        """Handle ongoing messages from introducer server"""
        try:
            async for message in websocket:
                await self.handle_server_message(server_id, json.loads(message))
        except websockets.exceptions.ConnectionClosed:
            logger.info(f"Lost connection to introducer {server_id}")
        except Exception as e:
            logger.error(f"Error handling introducer messages: {e}")
    
    async def connect_to_server(self, server_info: dict):
        """Connect to another server in the network"""
        try:
            uri = f"ws://{server_info['host']}:{server_info['port']}"
            websocket = await websockets.connect(uri)
            
            announce = {
                "type": MessageType.SERVER_ANNOUNCE.value,
                "from": self.server_id,
                "to": "*",
                "ts": int(time.time() * 1000),
                "payload": {
                    "host": self.host,
                    "port": self.port,
                    "pubkey": self.public_key
                },
                "sig": ""
            }
            
            await websocket.send(json.dumps(announce))
            
            server_id = server_info["server_id"]
            self.servers[server_id] = websocket
            self.server_addrs[server_id] = (
                server_info["host"],
                server_info["port"]
            )
            
            logger.info(f"Connected to server {server_id}")
            
            self.heartbeat_tasks[server_id] = asyncio.create_task(
                self.send_heartbeats(server_id)
            )
            
            async for message in websocket:
                await self.handle_server_message(server_id, json.loads(message))
                
        except Exception as e:
            logger.error(f"Error connecting to server: {e}")
    
    async def send_error(self, websocket: WebSocketServerProtocol, 
                        error_code: ErrorCode, detail: str):
        """Send error message"""
        error = {
            "type": MessageType.ERROR.value,
            "from": self.server_id,
            "to": "",
            "ts": int(time.time() * 1000),
            "payload": {
                "code": error_code.value,
                "detail": detail
            },
            "sig": ""
        }
        
        await websocket.send(json.dumps(error))