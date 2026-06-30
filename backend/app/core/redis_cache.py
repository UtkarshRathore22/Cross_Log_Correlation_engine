"""
ONGC Cybersecurity Platform - Redis Cache
==========================================
Redis client wrapper for caching correlation results,
session data, and real-time event buffering.
"""

import json
import redis.asyncio as aioredis
from typing import Any, Optional
from .config import settings


class RedisCache:
    """Async Redis cache client for the platform."""

    def __init__(self):
        self._redis: Optional[aioredis.Redis] = None

    async def connect(self):
        """Initialize Redis connection pool."""
        self._redis = aioredis.from_url(
            settings.REDIS_URL,
            encoding="utf-8",
            decode_responses=True,
            max_connections=20,
        )

    async def disconnect(self):
        """Close Redis connection."""
        if self._redis:
            await self._redis.close()

    async def get(self, key: str) -> Optional[Any]:
        """Retrieve a cached value by key."""
        if not self._redis:
            return None
        value = await self._redis.get(key)
        if value:
            try:
                return json.loads(value)
            except json.JSONDecodeError:
                return value
        return None

    async def set(self, key: str, value: Any, ttl: int = None):
        """Cache a value with optional TTL."""
        if not self._redis:
            return
        ttl = ttl or settings.REDIS_CACHE_TTL
        serialized = json.dumps(value, default=str)
        await self._redis.set(key, serialized, ex=ttl)

    async def delete(self, key: str):
        """Remove a cached entry."""
        if self._redis:
            await self._redis.delete(key)

    async def publish(self, channel: str, message: dict):
        """Publish a message to a Redis pub/sub channel (for real-time events)."""
        if self._redis:
            await self._redis.publish(channel, json.dumps(message, default=str))

    async def lpush(self, key: str, value: Any):
        """Push to a Redis list (for event buffering)."""
        if self._redis:
            await self._redis.lpush(key, json.dumps(value, default=str))

    async def lrange(self, key: str, start: int = 0, end: int = -1) -> list:
        """Read a range from a Redis list."""
        if not self._redis:
            return []
        items = await self._redis.lrange(key, start, end)
        return [json.loads(item) for item in items]

    async def incr(self, key: str) -> int:
        """Increment a counter."""
        if self._redis:
            return await self._redis.incr(key)
        return 0


# ── Singleton instance ───────────────────────────────────────────
cache = RedisCache()
