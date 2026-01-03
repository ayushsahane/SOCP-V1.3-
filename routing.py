"""
Message routing implementation for SOCP
Handles routing decisions and loop prevention
"""

import hashlib
import json
import time
from typing import Optional, Set, Dict
from collections import deque

class Router:
    def __init__(self, server_id: str):
        self.server_id = server_id
        
        # Message deduplication cache (hash -> timestamp)
        self.seen_messages: Dict[str, float] = {}
        
        # Cache cleanup interval (seconds)
        self.cache_cleanup_interval = 60
        self.last_cleanup = time.time()
        
        # Maximum cache size
        self.max_cache_size = 10000
        
    def compute_message_hash(self, message: dict) -> str:
        """Compute hash for message deduplication"""
        # Create unique identifier from message
        key_parts = [
            str(message.get("ts", "")),
            message.get("from", ""),
            message.get("to", ""),
            json.dumps(message.get("payload", {}), sort_keys=True)
        ]
        
        key = "|".join(key_parts)
        return hashlib.sha256(key.encode()).hexdigest()
    
    def is_duplicate(self, message: dict) -> bool:
        """Check if message is duplicate"""
        msg_hash = self.compute_message_hash(message)
        
        # Clean cache if needed
        self._cleanup_cache()
        
        # Check if seen
        if msg_hash in self.seen_messages:
            return True
        
        # Add to cache
        self.seen_messages[msg_hash] = time.time()
        
        # Prevent cache from growing too large
        if len(self.seen_messages) > self.max_cache_size:
            self._force_cleanup()
        
        return False
    
    def _cleanup_cache(self):
        """Clean old entries from cache"""
        current_time = time.time()
        
        # Only cleanup periodically
        if current_time - self.last_cleanup < self.cache_cleanup_interval:
            return
        
        self.last_cleanup = current_time
        
        # Remove entries older than 5 minutes
        cutoff_time = current_time - 300
        
        self.seen_messages = {
            k: v for k, v in self.seen_messages.items()
            if v > cutoff_time
        }
    
    def _force_cleanup(self):
        """Force cleanup when cache is too large"""
        # Keep only most recent half of entries
        sorted_entries = sorted(
            self.seen_messages.items(),
            key=lambda x: x[1],
            reverse=True
        )
        
        keep_count = self.max_cache_size // 2
        self.seen_messages = dict(sorted_entries[:keep_count])
    
    def should_forward(self, message: dict) -> bool:
        """Determine if message should be forwarded"""
        # Don't forward duplicates
        if self.is_duplicate(message):
            return False
        
        # Don't forward messages from self
        if message.get("from") == self.server_id:
            return False
        
        # Forward broadcast messages
        if message.get("to") == "*":
            return True
        
        # Forward if not destination
        if message.get("to") != self.server_id:
            return True
        
        return False
    
    def determine_next_hop(self, target_user: str, 
                          user_locations: Dict[str, str],
                          servers: Dict[str, any]) -> Optional[str]:
        """Determine next hop for user delivery"""
        if target_user in user_locations:
            location = user_locations[target_user]
            
            if location == "local":
                return None  # Deliver locally
            elif location in servers:
                return location  # Forward to server
        
        return None  # User not found