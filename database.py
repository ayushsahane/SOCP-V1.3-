"""
Database handler for SOCP server
Manages persistent storage for users, profiles, and public channel
"""

import aiosqlite
import json
import uuid
from typing import Optional, Dict, List
from common.constants import DB_NAME

class Database:
    def __init__(self, db_path: str = DB_NAME):
        self.db_path = db_path
        self.conn = None
        
    async def connect(self):
        """Connect to database and create tables if needed"""
        self.conn = await aiosqlite.connect(self.db_path)
        await self.create_tables()
        
    async def close(self):
        """Close database connection"""
        if self.conn:
            await self.conn.close()
            
    async def create_tables(self):
        """Create required database tables"""
        # Users table
        await self.conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                user_id TEXT PRIMARY KEY,
                pubkey TEXT NOT NULL,
                privkey_store TEXT NOT NULL,
                pake_password TEXT NOT NULL,
                meta TEXT,
                version INTEGER NOT NULL DEFAULT 1
            )
        """)
        
        # Groups table (for public channel)
        await self.conn.execute("""
            CREATE TABLE IF NOT EXISTS groups (
                group_id TEXT PRIMARY KEY,
                creator_id TEXT NOT NULL,
                created_at INTEGER,
                meta TEXT,
                version INTEGER NOT NULL DEFAULT 1
            )
        """)
        
        # Group members table
        await self.conn.execute("""
            CREATE TABLE IF NOT EXISTS group_members (
                group_id TEXT NOT NULL,
                member_id TEXT NOT NULL,
                role TEXT DEFAULT 'member',
                wrapped_key TEXT NOT NULL,
                added_at INTEGER,
                PRIMARY KEY (group_id, member_id)
            )
        """)
        
        await self.conn.commit()
        
        # Create public channel if it doesn't exist
        await self.create_public_channel()
        
    async def create_public_channel(self):
        """Create the public channel if it doesn't exist"""
        cursor = await self.conn.execute(
            "SELECT group_id FROM groups WHERE group_id = 'public'"
        )
        result = await cursor.fetchone()
        
        if not result:
            await self.conn.execute("""
                INSERT INTO groups (group_id, creator_id, created_at, meta, version)
                VALUES ('public', 'system', strftime('%s', 'now') * 1000, '{}', 1)
            """)
            await self.conn.commit()
    
    async def register_user(self, user_id: str, pubkey: str, 
                           privkey_store: str, password: str, 
                           meta: Optional[Dict] = None) -> bool:
        """Register a new user"""
        try:
            meta_json = json.dumps(meta) if meta else "{}"
            await self.conn.execute("""
                INSERT INTO users (user_id, pubkey, privkey_store, pake_password, meta, version)
                VALUES (?, ?, ?, ?, ?, 1)
            """, (user_id, pubkey, privkey_store, password, meta_json))
            await self.conn.commit()
            
            # Add user to public channel
            await self.add_user_to_public_channel(user_id, pubkey)
            return True
        except aiosqlite.IntegrityError:
            return False  # User already exists
            
    async def get_user(self, user_id: str) -> Optional[Dict]:
        """Get user information"""
        cursor = await self.conn.execute("""
            SELECT user_id, pubkey, privkey_store, pake_password, meta, version
            FROM users WHERE user_id = ?
        """, (user_id,))
        
        result = await cursor.fetchone()
        if result:
            return {
                'user_id': result[0],
                'pubkey': result[1],
                'privkey_store': result[2],
                'pake_password': result[3],
                'meta': json.loads(result[4]) if result[4] else {},
                'version': result[5]
            }
        return None
    
    async def get_user_pubkey(self, user_id: str) -> Optional[str]:
        """Get user's public key"""
        cursor = await self.conn.execute(
            "SELECT pubkey FROM users WHERE user_id = ?", 
            (user_id,)
        )
        result = await cursor.fetchone()
        return result[0] if result else None
    
    async def add_user_to_public_channel(self, user_id: str, pubkey: str):
        """Add user to public channel"""
        # Generate wrapped key (in real implementation, this would be encrypted)
        # For now, using a placeholder
        wrapped_key = f"wrapped_key_for_{user_id}"
        
        try:
            await self.conn.execute("""
                INSERT INTO group_members (group_id, member_id, role, wrapped_key, added_at)
                VALUES ('public', ?, 'member', ?, strftime('%s', 'now') * 1000)
            """, (user_id, wrapped_key))
            
            # Update public channel version
            await self.conn.execute("""
                UPDATE groups SET version = version + 1 WHERE group_id = 'public'
            """)
            
            await self.conn.commit()
        except aiosqlite.IntegrityError:
            pass  # User already in public channel
    
    async def get_public_channel_members(self) -> List[Dict]:
        """Get all members of public channel"""
        cursor = await self.conn.execute("""
            SELECT gm.member_id, gm.wrapped_key, u.pubkey
            FROM group_members gm
            JOIN users u ON gm.member_id = u.user_id
            WHERE gm.group_id = 'public'
        """)
        
        results = await cursor.fetchall()
        return [
            {
                'member_id': row[0],
                'wrapped_key': row[1],
                'pubkey': row[2]
            }
            for row in results
        ]
    
    async def verify_user_password(self, user_id: str, password: str) -> bool:
        """Verify user password (simplified - in production use proper PAKE)"""
        user = await self.get_user(user_id)
        if user:
            # In production, use proper password verification
            # For now, simple comparison
            return user['pake_password'] == password
        return False