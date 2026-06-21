# Configuration
import os

class Settings:
    APP_NAME: str = "Identity Sprawl Detection Platform"
    APP_VERSION: str = "1.0.0"
    DEBUG: bool = True
    
    # Synthetic data settings
    NUM_USERS: int = 200
    NUM_SERVICE_ACCOUNTS: int = 30
    NUM_GROUPS: int = 50
    
    # Risk thresholds
    RISK_CRITICAL: int = 80
    RISK_HIGH: int = 60
    RISK_MEDIUM: int = 40
    RISK_LOW: int = 20
    
    # Anomaly detection
    ANOMALY_CONTAMINATION: float = 0.1
    
    # Platforms
    PLATFORMS: list = [
        "Active Directory",
        "AWS IAM",
        "Okta",
        "Salesforce",
        "ServiceNow"
    ]
    
    # Token rotation policy (days)
    TOKEN_ROTATION_POLICY: int = 90
    
    # Dormancy threshold (days)
    DORMANCY_THRESHOLD: int = 60

settings = Settings()
