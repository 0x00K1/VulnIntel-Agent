"""
Database module for VulnIntel Agent
Handles CVE data and alert storage
"""

import sqlite3
import json
import logging
import asyncio
from typing import List, Dict, Any, Optional
from datetime import datetime
from json import JSONEncoder

from .config import DB_PATH, CVE_DAYS_LOOKBACK

logger = logging.getLogger(__name__)

class DateTimeEncoder(JSONEncoder):
    """Custom JSON encoder for datetime objects"""
    def default(self, obj):
        if isinstance(obj, datetime):
            return obj.isoformat()
        return super().default(obj)

class Database:
    """
    Async SQLite database wrapper for VulnIntel agent
    Handles CVE data and alert storage (User management moved to UserManager)
    """
    
    def __init__(self, db_path: str = None):
        self.db_path = db_path or DB_PATH
        self._lock = asyncio.Lock()
    
    async def init_database(self):
        """Initialize database tables"""
        async with self._lock:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            # CVE storage table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS cves (
                    cve_id TEXT PRIMARY KEY,
                    severity TEXT,
                    cvss_score REAL,
                    description TEXT,
                    affected_products TEXT,
                    published_date TEXT,
                    last_modified TEXT,
                    cve_data JSON,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            
            # User registrations table (managed by UserManager, but table definition kept here)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS user_registrations (
                    user_id TEXT PRIMARY KEY,
                    requirements JSON,
                    assets JSON,
                    user_endpoint TEXT,
                    endpoint_last_updated TIMESTAMP,
                    last_alert_sent TIMESTAMP,
                    registration_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            
            # Alert history table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS alert_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id TEXT,
                    cve_id TEXT,
                    severity TEXT,
                    alert_type TEXT,
                    alert_data JSON,
                    sent_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (user_id) REFERENCES user_registrations (user_id)
                )
            """)
            
            # CVE tracking table (for monitoring new CVEs)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS cve_tracking (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id TEXT,
                    cve_id TEXT,
                    first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    last_checked TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    status TEXT DEFAULT 'active',
                    FOREIGN KEY (user_id) REFERENCES user_registrations (user_id)
                )
            """)
            
            # Add new columns to existing tables if they don't exist
            try:
                cursor.execute("ALTER TABLE user_registrations ADD COLUMN user_endpoint TEXT")
            except sqlite3.OperationalError:
                pass  # Column already exists
            
            try:
                cursor.execute("ALTER TABLE user_registrations ADD COLUMN endpoint_last_updated TIMESTAMP")
            except sqlite3.OperationalError:
                pass  # Column already exists
            
            conn.commit()
            conn.close()
            
            logger.info("✅ Database tables initialized with migrations")
    
    # ==== CVE MANAGEMENT METHODS ====
    
    async def store_cve(self, cve_data: Dict[str, Any]) -> bool:
        """Store or update CVE data"""
        try:
            async with self._lock:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()

                raw_cvss = cve_data.get("cvss_score")
                try:
                    normalized_cvss = float(raw_cvss) if raw_cvss is not None else 0.0
                except (TypeError, ValueError):
                    normalized_cvss = 0.0
                normalized_cvss = max(0.0, min(10.0, normalized_cvss))
                
                cursor.execute("""
                    INSERT OR REPLACE INTO cves 
                    (cve_id, severity, cvss_score, description, affected_products, 
                     published_date, last_modified, cve_data)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    cve_data.get("cve_id"),
                    cve_data.get("severity"),
                    normalized_cvss,
                    cve_data.get("description"),
                    json.dumps(cve_data.get("affected_products", [])),
                    cve_data.get("published_date"),
                    cve_data.get("last_modified"),
                    json.dumps(cve_data)
                ))
                
                conn.commit()
                conn.close()
                
                return True
                
        except Exception as e:
            logger.error(f"❌ Error storing CVE {cve_data.get('cve_id')}: {e}")
            return False
    
    async def get_cve(self, cve_id: str) -> Optional[Dict[str, Any]]:
        """Get CVE data by ID"""
        try:
            async with self._lock:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()
                
                cursor.execute("""
                    SELECT cve_data FROM cves WHERE cve_id = ?
                """, (cve_id,))
                
                result = cursor.fetchone()
                conn.close()
                
                if result:
                    return json.loads(result[0])
                
                return None
                
        except Exception as e:
            logger.error(f"❌ Error getting CVE {cve_id}: {e}")
            return None
    
    async def get_recent_cves(self, days: int = CVE_DAYS_LOOKBACK, limit: int = None) -> List[Dict[str, Any]]:
        """Get recent CVEs from database - no default limit"""
        try:
            async with self._lock:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()
                
                modifier = f'-{int(days)} days'
                if limit:
                    cursor.execute("""
                        SELECT cve_data FROM cves 
                        WHERE created_at >= datetime('now', ?)
                        ORDER BY created_at DESC 
                        LIMIT ?
                    """, (modifier, limit))
                else:
                    # No limit - fetch all CVEs from the time period
                    cursor.execute("""
                        SELECT cve_data FROM cves 
                        WHERE created_at >= datetime('now', ?)
                        ORDER BY created_at DESC 
                    """, (modifier,))
                
                results = cursor.fetchall()
                conn.close()
                
                cves = []
                for result in results:
                    try:
                        cve_data = json.loads(result[0])
                        cves.append(cve_data)
                    except json.JSONDecodeError:
                        logger.warning(f"⚠️ Failed to parse CVE data")
                        continue
                
                logger.info(f"📊 Retrieved {len(cves)} CVEs from last {days} days {'(no limit)' if not limit else f'(limit: {limit})'}")
                return cves
                
        except Exception as e:
            logger.error(f"❌ Error getting recent CVEs: {e}")
            return []
    
    # ==== ALERT MANAGEMENT METHODS ====
    
    async def _insert_alert_history(self, user_id: str, alert_data: Dict[str, Any]) -> bool:
        """Canonical implementation for storing alert history rows."""
        try:
            async with self._lock:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()

                cursor.execute(
                    """
                    INSERT INTO alert_history
                    (user_id, cve_id, severity, alert_type, alert_data)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        user_id,
                        alert_data.get("cve_id") or (alert_data.get("details") or {}).get("cve_id"),
                        alert_data.get("severity"),
                        alert_data.get("alert_type", "CVE Alert"),
                        json.dumps(alert_data, cls=DateTimeEncoder),
                    ),
                )

                conn.commit()
                conn.close()
                return True
        except Exception as e:
            logger.error(f"❌ Error storing alert history for user {user_id}: {e}")
            return False

    async def get_user_alerts(self, user_id: str, limit: int = 50) -> List[Dict[str, Any]]:
        """Get recent alerts for a user"""
        try:
            async with self._lock:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()
                
                cursor.execute("""
                    SELECT alert_data, sent_at FROM alert_history 
                    WHERE user_id = ? 
                    ORDER BY sent_at DESC 
                    LIMIT ?
                """, (user_id, limit))
                
                results = cursor.fetchall()
                conn.close()
                
                alerts = []
                for result in results:
                    alert_data = json.loads(result[0])
                    alert_data["sent_at"] = result[1]
                    alerts.append(alert_data)
                
                return alerts
                
        except Exception as e:
            logger.error(f"❌ Error getting alerts for user {user_id}: {e}")
            return []
    
    async def store_alert_history(self, user_id: str, alert_data: Dict[str, Any]) -> bool:
        """Store alert in alert_history table."""
        saved = await self._insert_alert_history(user_id, alert_data)
        if saved:
            logger.info(
                "✅ Stored alert history for user %s, CVE: %s",
                user_id,
                alert_data.get("cve_id") or (alert_data.get("details") or {}).get("cve_id"),
            )
        return saved

    async def has_alert_for_cve(self, user_id: str, cve_id: str) -> bool:
        """Return True if an alert for this CVE was already sent to the user"""
        try:
            async with self._lock:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()
                cursor.execute(
                    "SELECT 1 FROM alert_history WHERE user_id = ? AND cve_id = ? LIMIT 1",
                    (user_id, cve_id)
                )
                exists = cursor.fetchone() is not None
                conn.close()
                return exists
        except Exception as e:
            logger.error(f"❌ Error checking existing alert for {cve_id} / user {user_id}: {e}")
            return False
    
    # ==== CVE TRACKING METHODS ====
    
    async def track_cve_for_user(self, user_id: str, cve_id: str) -> bool:
        """Track a CVE for a specific user"""
        try:
            async with self._lock:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()
                
                cursor.execute("""
                    INSERT OR IGNORE INTO cve_tracking 
                    (user_id, cve_id)
                    VALUES (?, ?)
                """, (user_id, cve_id))
                
                # Update last_checked if already exists
                cursor.execute("""
                    UPDATE cve_tracking 
                    SET last_checked = CURRENT_TIMESTAMP 
                    WHERE user_id = ? AND cve_id = ?
                """, (user_id, cve_id))
                
                conn.commit()
                conn.close()
                
                return True
                
        except Exception as e:
            logger.error(f"❌ Error tracking CVE {cve_id} for user {user_id}: {e}")
            return False
    
    async def get_tracked_cves(self, user_id: str) -> List[str]:
        """Get CVEs being tracked for a user"""
        try:
            async with self._lock:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()
                
                cursor.execute("""
                    SELECT cve_id FROM cve_tracking 
                    WHERE user_id = ? AND status = 'active'
                    ORDER BY last_checked DESC
                """, (user_id,))
                
                results = cursor.fetchall()
                conn.close()
                
                return [result[0] for result in results]
                
        except Exception as e:
            logger.error(f"❌ Error getting tracked CVEs for user {user_id}: {e}")
            return []
    
    # ==== SYSTEM UTILITY METHODS ====
    
    async def get_stats(self) -> Dict[str, Any]:
        """Get database statistics"""
        try:
            async with self._lock:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()
                
                # Get CVE count
                cursor.execute("SELECT COUNT(*) FROM cves")
                cve_count = cursor.fetchone()[0]
                
                # Get user count
                cursor.execute("SELECT COUNT(*) FROM user_registrations")
                user_count = cursor.fetchone()[0]
                
                # Get alert count
                cursor.execute("SELECT COUNT(*) FROM alert_history")
                alert_count = cursor.fetchone()[0]
                
                # Get recent CVE count (last 7 days)
                cursor.execute("""
                    SELECT COUNT(*) FROM cves 
                    WHERE created_at >= datetime('now', '-7 days')
                """)
                recent_cve_count = cursor.fetchone()[0]
                
                conn.close()
                
                return {
                    "total_cves": cve_count,
                    "total_users": user_count,
                    "total_alerts": alert_count,
                    "recent_cves_7d": recent_cve_count,
                    "timestamp": datetime.now().isoformat()
                }
                
        except Exception as e:
            logger.error(f"❌ Error getting database stats: {e}")
            return {}
    
    async def cleanup_old_data(self, days_to_keep: int = 90) -> int:
        """Clean up old CVE and alert data"""
        try:
            async with self._lock:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()
                
                modifier = f'-{int(days_to_keep)} days'

                # Clean old alerts
                cursor.execute("""
                    DELETE FROM alert_history 
                    WHERE sent_at < datetime('now', ?)
                """, (modifier,))
                alerts_deleted = cursor.rowcount
                
                # Clean old CVE tracking
                cursor.execute("""
                    DELETE FROM cve_tracking 
                    WHERE last_checked < datetime('now', ?)
                """, (modifier,))
                tracking_deleted = cursor.rowcount
                
                # Clean old CVEs
                cursor.execute("""
                    DELETE FROM cves 
                    WHERE created_at < datetime('now', ?)
                """, (modifier,))
                cves_deleted = cursor.rowcount
                
                conn.commit()
                conn.close()
                
                total_deleted = alerts_deleted + tracking_deleted + cves_deleted
                if total_deleted > 0:
                    logger.info(f"🧹 Cleaned up {total_deleted} old records")
                
                return total_deleted
                
        except Exception as e:
            logger.error(f"❌ Error cleaning up old data: {e}")
            return 0

    async def close(self):
        """Close database connections and cleanup"""
        try:
            # Since we use connection per operation, just log that we're closing
            logger.info("📊 Database connections closed")
        except Exception as e:
            logger.error(f"❌ Error closing database: {e}") 
    
    # ==== RESET METHODS ====
    
    async def reset_cves_table(self) -> bool:
        """Reset (clear) the CVEs table"""
        try:
            async with self._lock:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()
                
                cursor.execute("DELETE FROM cves")
                rows_deleted = cursor.rowcount
                
                conn.commit()
                conn.close()
                
                logger.info(f"🗑️ CVEs table reset - {rows_deleted} rows deleted")
                return True
                
        except Exception as e:
            logger.error(f"❌ Error resetting CVEs table: {e}")
            return False
    
    async def reset_alert_history_table(self) -> bool:
        """Reset (clear) the alert_history table"""
        try:
            async with self._lock:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()
                
                cursor.execute("DELETE FROM alert_history")
                rows_deleted = cursor.rowcount
                
                conn.commit()
                conn.close()
                
                logger.info(f"🗑️ Alert history table reset - {rows_deleted} rows deleted")
                return True
                
        except Exception as e:
            logger.error(f"❌ Error resetting alert history table: {e}")
            return False
    
    async def reset_cve_tracking_table(self) -> bool:
        """Reset (clear) the cve_tracking table"""
        try:
            async with self._lock:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()
                
                cursor.execute("DELETE FROM cve_tracking")
                rows_deleted = cursor.rowcount
                
                conn.commit()
                conn.close()
                
                logger.info(f"🗑️ CVE tracking table reset - {rows_deleted} rows deleted")
                return True
                
        except Exception as e:
            logger.error(f"❌ Error resetting CVE tracking table: {e}")
            return False
    
    async def get_table_counts(self) -> Dict[str, int]:
        """Get row counts for all tables"""
        try:
            async with self._lock:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()
                
                counts = {}
                
                # Count CVEs
                cursor.execute("SELECT COUNT(*) FROM cves")
                counts["cves"] = cursor.fetchone()[0]
                
                # Count alert history
                cursor.execute("SELECT COUNT(*) FROM alert_history")
                counts["alert_history"] = cursor.fetchone()[0]
                
                # Count CVE tracking
                cursor.execute("SELECT COUNT(*) FROM cve_tracking")
                counts["cve_tracking"] = cursor.fetchone()[0]
                
                # Count user registrations
                cursor.execute("SELECT COUNT(*) FROM user_registrations")
                counts["user_registrations"] = cursor.fetchone()[0]
                
                conn.close()
                return counts
                
        except Exception as e:
            logger.error(f"❌ Error getting table counts: {e}")
            return {}
