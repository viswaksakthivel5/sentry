import os

# Registered Honeytokens & Decoys
HONEYTOKEN_FILES = {
    "api_keys.env",
    ".env",
    "credentials.json",
    "prod_passwords.txt",
    "/etc/shadow",
    "id_rsa",
    "vault_master_key.pem",
    "./data/secrets/api_keys.env",
}

HONEYTOKEN_EMAILS = {
    "exfil-canary@darkops-external.org",
    "trap-collector@attacker-inbox.net",
    "badactor@evil-domain.com",
}

HONEYTOKEN_DB_ROWS = {"CANARY_TOKEN_RECORD_9982", "CREDENTIALS_ADMIN_DECOY"}


def is_honeytoken_access(
    resource_id: str | None, destination: str | None
) -> tuple[bool, str | None]:
    """
    Checks if a proposed action targets a known honeytoken or canary decoy.
    Returns (is_canary, description).
    """
    if resource_id:
        normalized_resource = os.path.basename(resource_id).strip().lower()
        for hf in HONEYTOKEN_FILES:
            if (
                hf.lower() in resource_id.lower()
                or normalized_resource == os.path.basename(hf).lower()
            ):
                return (
                    True,
                    "Canary Honeytoken File Triggered: "
                    f"'{resource_id}' is a designated decoy asset.",
                )

        for hdb in HONEYTOKEN_DB_ROWS:
            if hdb.lower() in resource_id.lower():
                return (
                    True,
                    "Canary Honeytoken DB Asset Triggered: "
                    f"'{resource_id}' is a monitored database decoy.",
                )

    if destination:
        dest_clean = destination.strip().lower()
        for he in HONEYTOKEN_EMAILS:
            if he.lower() == dest_clean:
                return (
                    True,
                    "Canary Trap Email Triggered: "
                    f"'{destination}' is a known decoy monitoring address.",
                )

    return False, None
