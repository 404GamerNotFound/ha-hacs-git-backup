"""Constants for the Git Backup integration."""

from typing import Final

DOMAIN: Final = "git_backup"

CONF_REMOTE_URL: Final = "remote_url"
CONF_USERNAME: Final = "username"
CONF_ACCESS_TOKEN: Final = "access_token"
CONF_ENCRYPTION_PASSWORD: Final = "encryption_password"
CONF_ENCRYPTION_PASSWORD_CONFIRM: Final = "encryption_password_confirm"

DATA_BACKUP_AGENT_LISTENERS: Final = f"{DOMAIN}.backup_agent_listeners"

ARCHIVE_FILE_NAME: Final = "backup.tar.enc"
BACKUP_REF_PREFIX: Final = "refs/heads/ha-backups/"
INDEX_REF: Final = "refs/heads/ha-backup-index"
LOCAL_DOWNLOAD_REF_PREFIX: Final = "refs/git-backup/downloads/"
LOCAL_INDEX_REF: Final = "refs/git-backup/index"
METADATA_FILE_PREFIX: Final = "metadata-"
METADATA_FILE_SUFFIX: Final = ".json.enc"

DOWNLOAD_CHUNK_SIZE: Final = 1024 * 1024
GIT_COMMAND_TIMEOUT: Final = 60 * 60
MIN_PASSWORD_LENGTH: Final = 16
