DETECTION_RULES = {

    "RECONNAISSANCE": {
        "commands": [
            "whoami", "id", "uname", "hostname",
            "pwd", "ifconfig", "ip", "netstat"
        ],
        "severity": "LOW",
        "score": 10
    },

    "FILE_DISCOVERY": {
        "commands": [
            "ls", "find", "locate", "cat"
        ],
        "severity": "MEDIUM",
        "score": 20
    },

    "PRIVILEGE_ESCALATION": {
        "commands": [
            "sudo", "su", "chmod", "chown"
        ],
        "severity": "HIGH",
        "score": 40
    },

    "DOWNLOAD_ACTIVITY": {
        "commands": [
            "wget", "curl", "ftp", "scp"
        ],
        "severity": "HIGH",
        "score": 40
    },

    "DESTRUCTIVE_ACTIVITY": {
        "commands": [
            "rm", "mkfs", "dd", "shutdown", "reboot"
        ],
        "severity": "CRITICAL",
        "score": 60
    }
}


HTTP_SUSPICIOUS_PATHS = [
    "/admin",
    "/wp-admin",
    "/phpmyadmin",
    "/.env",
    "/config",
    "/backup"
]


DATABASE_SUSPICIOUS_KEYWORDS = [
    "SELECT * FROM",
    "UNION SELECT",
    "DROP TABLE",
    "OR 1=1",
    "INFORMATION_SCHEMA",
    "SLEEP("
]