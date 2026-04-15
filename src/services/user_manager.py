"""
User Manager for VulnIntel Agent v2.0.0
Handles user registration, preferences, and session management
"""

import sqlite3
import json
import logging
import os
import asyncio
from typing import Dict, List, Optional, Any
from datetime import datetime
from ..models.registration import UserRegistration, UserProfile, RegistrationResponse
from ..core.config import DB_PATH
from ..core.database import DateTimeEncoder

logger = logging.getLogger(__name__)


class UserManager:
    """
    Comprehensive User Manager for VulnIntel Agent
    Handles all user-related database operations and business logic
    """
    
    def __init__(self, db_path: str = None):
        # Use global DB_PATH from config unless explicitly overridden
        self.db_path = db_path or DB_PATH
        self._lock = asyncio.Lock()
        # Ensure parent directory exists (especially if DB_PATH points to a volume mount)
        dir_path = os.path.dirname(self.db_path)
        if dir_path:
            os.makedirs(dir_path, exist_ok=True)
    
    # ==== CORE USER MANAGEMENT METHODS ====
    
    async def register_user_comprehensive(self, registration: UserRegistration) -> RegistrationResponse:
        """
        Comprehensive user registration with full validation and RegistrationResponse
        This is the main registration method that should be used by the API endpoint
        """
        try:
            registration_id = f"reg_{int(datetime.now().timestamp())}_{registration.user_id[:8]}"
            
            # Validate registration data
            validation_result = await self._validate_registration(registration)
            if not validation_result["valid"]:
                return RegistrationResponse(
                    status="rejected",
                    message=f"Registration validation failed: {validation_result['reason']}",
                    user_id=registration.user_id,
                    registration_id=registration_id,
                    recommended_actions=[
                        "Please fix the validation errors and try again",
                        "Contact support if you need assistance"
                    ]
                )
            
            # Store user registration
            success = await self.store_user_registration(
                registration.user_id,
                requirements=registration.model_dump(),
                assets=registration.assets,
                user_endpoint=registration.user_endpoint
            )
            
            if not success:
                return RegistrationResponse(
                    status="error",
                    message="Failed to store user registration in database",
                    user_id=registration.user_id,
                    registration_id=registration_id,
                    recommended_actions=[
                        "Please try again",
                        "Contact support if the problem persists"
                    ]
                )
            
            # Generate success response
            return RegistrationResponse(
                status="connected",
                message="Successfully registered with VulnIntel agent",
                user_id=registration.user_id,
                capabilities_enabled=[
                    "cve_monitoring",
                    "vulnerability_assessment", 
                    "threat_intelligence",
                    "asset_analysis",
                    "alert_management",
                    "compliance_monitoring"
                ],
                monitoring_started=True,
                assets_count=len(registration.assets),
                recommended_actions=[
                    "Your assets are being analyzed for vulnerabilities",
                    "You will receive alerts based on your preferences",
                    "Check the dashboard for real-time security insights",
                    "Configure additional alert channels if needed"
                ],
                registration_id=registration_id
            )
            
        except Exception as e:
            logger.error(f"❌ Comprehensive registration failed for user {registration.user_id}: {e}")
            return RegistrationResponse(
                status="error",
                message=f"Registration failed due to internal error: {str(e)}",
                user_id=registration.user_id,
                registration_id=f"error_{int(datetime.now().timestamp())}",
                recommended_actions=[
                    "Please try again later",
                    "Contact support with the registration ID if the problem persists"
                ]
            )
    
    async def _validate_registration(self, registration: UserRegistration) -> Dict[str, Any]:
        """Validate user registration data"""
        try:
            # Check required fields
            if not registration.assets:
                return {"valid": False, "reason": "At least one asset is required"}
            
            if registration.severity_threshold not in ["low", "medium", "high", "critical"]:
                return {"valid": False, "reason": "Invalid severity threshold"}

            # Validate risk_tolerance if provided
            valid_risk_tolerances = {"low", "medium", "high"}
            if registration.risk_tolerance not in valid_risk_tolerances:
                return {
                    "valid": False,
                    "reason": f"risk_tolerance must be one of: {', '.join(sorted(valid_risk_tolerances))}",
                }

            # Validate user_endpoint URL format if provided
            if registration.user_endpoint:
                from urllib.parse import urlparse
                _parsed = urlparse(registration.user_endpoint)
                if not _parsed.scheme or not _parsed.netloc:
                    return {
                        "valid": False,
                        "reason": "user_endpoint must be a valid URL (e.g. http://host:port)",
                    }
                if _parsed.scheme not in {"http", "https"}:
                    return {
                        "valid": False,
                        "reason": "user_endpoint scheme must be 'http' or 'https'",
                    }

            # Validate custom_keywords – each entry must be a non-empty string
            for kw in registration.custom_keywords or []:
                if not isinstance(kw, str) or not kw.strip():
                    return {
                        "valid": False,
                        "reason": "Each custom_keyword must be a non-empty string",
                    }
            
            # Validate assets structure
            for asset in registration.assets:
                if isinstance(asset, dict):
                    if not asset.get("name"):
                        return {"valid": False, "reason": "Each asset object must have a 'name' field (id is generated by the agent)"}
                elif not isinstance(asset, str):
                    return {"valid": False, "reason": "Assets must be strings or objects with a 'name' field"}
            
            return {"valid": True, "reason": "Registration data is valid"}
            
        except Exception as e:
            return {"valid": False, "reason": f"Validation error: {str(e)}"}
    
    async def store_user_registration(self, user_id: str, requirements: Dict[str, Any] = None,
                                    assets: List[Any] = None,
                                    user_endpoint: str = None) -> bool:
        """Store or update user registration"""
        try:
            async with self._lock:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()
                
                # If no endpoint provided, retain existing endpoint
                if user_endpoint is None:
                    cursor.execute("SELECT user_endpoint FROM user_registrations WHERE user_id = ?", (user_id,))
                    existing = cursor.fetchone()
                    if existing:
                        user_endpoint = existing[0]
                
                # Convert datetime objects to ISO format strings
                requirements_json = json.dumps(requirements or {}, cls=DateTimeEncoder)
                assets_json = json.dumps(assets or [], cls=DateTimeEncoder)
                
                cursor.execute("""
                    INSERT OR REPLACE INTO user_registrations 
                    (user_id, requirements, assets, user_endpoint, endpoint_last_updated, last_alert_sent)
                    VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
                """, (
                    user_id,
                    requirements_json,
                    assets_json,
                    user_endpoint
                ))
                
                conn.commit()
                conn.close()
                
                logger.info(f"✅ Stored registration for user {user_id} with endpoint {user_endpoint}")
                return True
                
        except Exception as e:
            logger.error(f"❌ Error storing registration for user {user_id}: {e}")
            return False
    
    async def store_auth_key(self, user_id: str, auth_key: str) -> bool:
        """Store auth key for secure alert communication"""
        try:
            async with self._lock:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()
                
                # Create auth_keys table if it doesn't exist
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS auth_keys (
                        user_id TEXT PRIMARY KEY,
                        auth_key TEXT NOT NULL,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        last_used TIMESTAMP
                    )
                """)
                
                cursor.execute("""
                    INSERT OR REPLACE INTO auth_keys (user_id, auth_key, created_at)
                    VALUES (?, ?, CURRENT_TIMESTAMP)
                """, (user_id, auth_key))
                
                conn.commit()
                conn.close()
                
                logger.info(f"🔐 Stored auth key for user {user_id}")
                return True
                
        except Exception as e:
            logger.error(f"❌ Error storing auth key for user {user_id}: {e}")
            return False
    
    async def get_auth_key(self, user_id: str) -> Optional[str]:
        """Retrieve auth key for user without deadlocking the internal lock."""
        try:
            logger.info(f"[UserManager] Getting auth key for user {user_id}")
            # Acquire lock only for DB access
            async with self._lock:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()
                cursor.execute("SELECT auth_key FROM auth_keys WHERE user_id = ?", (user_id,))
                row = cursor.fetchone()
                conn.close()

            if row:
                auth_key: str = row[0]
                logger.info(f"[UserManager] Auth key retrieved for user {user_id}: {auth_key[:8]}... (len={len(auth_key)})")
                # Update last_used timestamp outside the previous lock context to avoid deadlock
                try:
                    await self._update_auth_key_usage(user_id)
                except Exception as upd_err:
                    logger.warning(f"⚠️ Failed to update auth key usage for user {user_id}: {upd_err}")
                return auth_key
            else:
                logger.info(f"[UserManager] No auth key found for user {user_id}")
                return None

        except Exception as e:
            logger.error(f"❌ Error getting auth key for user {user_id}: {e}")
            return None
    
    async def _update_auth_key_usage(self, user_id: str):
        """Update last_used timestamp for auth key"""
        try:
            async with self._lock:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()
                cursor.execute("""
                    UPDATE auth_keys SET last_used = CURRENT_TIMESTAMP WHERE user_id = ?
                """, (user_id,))
                conn.commit()
                conn.close()
                logger.info(f"[UserManager] Auth key usage updated for user {user_id}")
        except Exception as e:
            logger.warning(f"⚠️ Failed to update auth key usage for user {user_id}: {e}")
    
    async def remove_auth_key(self, user_id: str) -> bool:
        """Remove auth key for user"""
        try:
            async with self._lock:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()
                
                cursor.execute("DELETE FROM auth_keys WHERE user_id = ?", (user_id,))
                affected = cursor.rowcount
                
                conn.commit()
                conn.close()
                
                if affected > 0:
                    logger.info(f"🔓 Removed auth key for user {user_id}")
                    return True
                return False
                
        except Exception as e:
            logger.error(f"❌ Error removing auth key for user {user_id}: {e}")
            return False

    async def get_user_registration(self, user_id: str) -> Optional[Dict[str, Any]]:
        """Get user registration data"""
        try:
            async with self._lock:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()
                
                cursor.execute("""
                    SELECT requirements, assets, user_endpoint, endpoint_last_updated, last_alert_sent, registration_date
                    FROM user_registrations 
                    WHERE user_id = ?
                """, (user_id,))
                
                result = cursor.fetchone()
                conn.close()
                
                if result:
                    return {
                        "user_id": user_id,
                        "requirements": json.loads(result[0]),
                        "assets": json.loads(result[1]),
                        "user_endpoint": result[2],
                        "endpoint_last_updated": result[3],
                        "last_alert_sent": result[4],
                        "registration_date": result[5]
                    }
                
                return None
                
        except Exception as e:
            logger.error(f"❌ Error getting registration for user {user_id}: {e}")
            return None

    async def get_user_endpoint(self, user_id: str) -> Optional[str]:
        """Get user endpoint for alert delivery"""
        try:
            async with self._lock:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()
                
                cursor.execute("""
                    SELECT user_endpoint FROM user_registrations 
                    WHERE user_id = ?
                """, (user_id,))
                
                result = cursor.fetchone()
                conn.close()
                
                return result[0] if result and result[0] else None
                
        except Exception as e:
            logger.error(f"❌ Error getting endpoint for user {user_id}: {e}")
            return None

    async def remove_user_registration(self, user_id: str) -> bool:
        """Remove a user registration record"""
        try:
            async with self._lock:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()
                cursor.execute("DELETE FROM user_registrations WHERE user_id = ?", (user_id,))
                conn.commit()
                deleted = cursor.rowcount > 0
                conn.close()
                if deleted:
                    logger.info(f"✅ Removed registration for user {user_id}")
                else:
                    logger.warning(f"ℹ️ User {user_id} not found in registrations table; treating as already removed")
                return True
        except Exception as e:
            logger.error(f"❌ Error removing registration for user {user_id}: {e}")
            return False

    # ==== LEGACY SYNC METHODS (for backwards compatibility) ====
    
    def get_user(self, user_id: str) -> Optional[Dict]:
        """Get user registration data (sync version for backwards compatibility)"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute("""
                SELECT requirements, assets, registration_date 
                FROM user_registrations 
                WHERE user_id = ?
            """, (user_id,))
            
            result = cursor.fetchone()
            conn.close()
            
            if result:
                return {
                    "user_id": user_id,
                    "requirements": json.loads(result[0]),
                    "assets": json.loads(result[1]),
                    "registration_date": result[2]
                }
            
            return None
            
        except Exception as e:
            logger.error(f"❌ Error getting user {user_id}: {e}")
            return None
    
    def get_all_users(self) -> List[Dict]:
        """Get all registered users (sync version)"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute("""
                SELECT user_id, requirements, assets, registration_date 
                FROM user_registrations
            """)
            
            results = cursor.fetchall()
            conn.close()
            
            users = []
            for result in results:
                users.append({
                    "user_id": result[0],
                    "requirements": json.loads(result[1]),
                    "assets": json.loads(result[2]),
                    "registration_date": result[3]
                })
            
            return users
            
        except Exception as e:
            logger.error(f"❌ Error getting all users: {e}")
            return []
    
    def get_user_profile(self, user_id: str) -> Optional[UserProfile]:
        """Get enhanced user profile (sync version)"""
        try:
            user_data = self.get_user(user_id)
            if not user_data:
                return None
            
            # Create UserRegistration from stored data
            registration = UserRegistration(
                user_id=user_id,
                assets=user_data["assets"],
                severity_threshold=user_data["requirements"].get("severity_threshold", "medium"),
                custom_keywords=user_data["requirements"].get("custom_keywords", []),
                risk_tolerance=user_data["requirements"].get("risk_tolerance", "medium")
            )
            
            # Create UserProfile
            return UserProfile(
                user_id=user_id,
                registration=registration,
                last_activity=datetime.now(),
                is_active=True
            )
            
        except Exception as e:
            logger.error(f"❌ Error getting user profile {user_id}: {e}")
            return None
