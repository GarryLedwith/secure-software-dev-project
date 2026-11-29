# StockDrop v1.0 - insecure baseline: config.py
#
#
# Threats in this file:
#   TH5 Information disclosure (A02 Security Misconfiguration)
#       Secrets hard-coded in source, and the debug flag switched on.
#       Fixed in v2.0 by C6 (secrets from the environment) and C5 (debug off).
#   TH7 Tampering (A01 Broken Access Control)
#       The upload directory sits inside the static web root.
#       Fixed in v2.0 by C9 (uploads/ outside the web root).
#
# Dependency assumptions not met: D2 (file permissions), D5 (secrets supplied
# by the host and never committed).


# TH5: signing secret committed to the repository (asset A5). It is also never
# used, because the session cookie in app.py is a bare user ID (TH1).
SECRET_KEY = "thenotsosecretsecretkey"

# TH5: admin credentials are literals, so every install has the same admin
# password. db.py seeds the admin account from these values.
ADMIN_EMAIL = "admin@stockdrop.local"
ADMIN_PASSWORD = "password"


# D2 not applied: both are created in the working directory at startup with
# default permissions, so other accounts on the host can read them.
DB_PATH = "stockdrop.db"
UPLOAD_DIR = "static/uploads"      # TH7: inside the static web root, served by /static

# TH5: debug=True makes FastAPI render stack traces (SQL text, file paths) in
# the browser (exit point EX2).
DEBUG = True
