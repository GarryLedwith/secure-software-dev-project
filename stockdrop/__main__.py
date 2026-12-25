"""CLI for StockDrop. Used by the server operator (trust level T5)

    python -m stockdrop keygen
    python -m stockdrop init-db --admin-email ops@example.ie --admin-name "Ops Admin" --admin-phone "+353 1 234 5678"
    python -m stockdrop serve [--host 127.0.0.1] [--port 8000]

C6: ``keygen`` prints fresh secrets for the environment (STOCKDROP_MASTER_KEY and STOCKDROP_SESSION_SECRET) that are never stored by the app.  
C1: every argument is validated by an argparse ``type`` function that reuses
the same validators as the web forms before it is used.
C2: the admin password is read with ``getpass`` so it never appears on the
command line, in shell history or in ``ps`` output, and is hashed from a wiped
``bytearray`` like every other password.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import os
import sys

from pydantic import ValidationError

from . import audit, config, crypto, db, repository, security, validation


# argparse ``type`` functions for the CLI arguments (C1).
# https://docs.python.org/3/library/argparse.html#type
# https://docs.python.org/3/library/argparse.html#argparse.ArgumentTypeError
# email, name and phone are validated by the same functions as the web forms, so the CLI cannot create an admin that the web app would reject.
def _email(value: str) -> str:
    try:
        return validation.validate_email(value)
    except ValidationError as exc:
        raise argparse.ArgumentTypeError("not a valid email address") from exc


def _name(value: str) -> str:
    try:
        return validation.validate_display_name(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _phone(value: str) -> str:
    try:
        return validation.validate_phone(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _port(value: str) -> int:
    if not value.isdigit() or not 1 <= int(value) <= 65535:
        raise argparse.ArgumentTypeError("port must be 1-65535")
    return int(value)


# https://docs.python.org/3/library/os.html#os.urandom
# https://docs.python.org/3/library/base64.html#base64.b64encode
# cmd_keygen prints two fresh random secrets for the environment (STOCKDROP_MASTER_KEY and STOCKDROP_SESSION_SECRET) that are never stored by the app (C6).
def cmd_keygen(_: argparse.Namespace) -> int:
    # C6 / S2: 32 random bytes each from os.urandom, printed once, never stored by the app.
    print("Add these to your environment (never commit them):")
    print(f"export STOCKDROP_MASTER_KEY={base64.b64encode(os.urandom(32)).decode()}")
    print(f"export STOCKDROP_SESSION_SECRET={base64.b64encode(os.urandom(32)).decode()}")
    return 0


# https://docs.python.org/3/library/getpass.html#getpass.getpass
# cmd_init_db creates the schema and the first admin account. 
# It prompts for the admin password twice, checks they match, and checks the password policy. 
# The password is hashed from a wiped bytearray (S4). 
# If the database already has users, it does nothing.
def cmd_init_db(args: argparse.Namespace) -> int:
    settings = config.load_settings()
    audit.configure(settings.log_path)
    keys = crypto.KeyMaterial(config.load_master_key())
    conn = db.connect(settings.db_path)
    try:
        db.init_schema(conn)
        if repository.count_users(conn):
            print("Database already initialised; no admin created.", file=sys.stderr)
            return 1
        pw1 = getpass.getpass("Admin password (12+ chars): ")
        pw2 = getpass.getpass("Repeat: ")
        if pw1 != pw2:
            print("Passwords do not match.", file=sys.stderr)
            return 1
        try:
            security.check_password_policy(pw1, args.admin_email)
        except security.PasswordPolicyError as exc:
            print(str(exc), file=sys.stderr)
            return 1
        buf = bytearray(pw1.encode("utf-8"))
        del pw1, pw2
        password_hash = security.hash_password(buf)
        user_id = repository.new_user_id()
        repository.create_user(
            conn, user_id=user_id, email_index=keys.email_index(args.admin_email),
            email_enc=keys.encrypt_field(user_id, "email", keys.normalise_email(args.admin_email)),
            name_enc=keys.encrypt_field(user_id, "name", args.admin_name),
            phone_enc=keys.encrypt_field(user_id, "phone", args.admin_phone),
            password_hash=password_hash, role="admin",
        )
        audit.record(conn, "register", user_id=user_id, client_ip=None, outcome="admin-created")
        print(f"Initialised {settings.db_path} with admin account.")
        return 0
    finally:
        conn.close()
        keys.close()


# https://uvicorn.dev/#uvicornrun
# https://uvicorn.dev/settings/#http
# cmd_serve runs the development server with uvicorn. 
# It uses the host and port from the CLI arguments.
def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from .app import create_app

    uvicorn.run(create_app(), host=args.host, port=args.port, server_header=False, date_header=False)
    return 0


# https://docs.python.org/3/library/argparse.html#subcommands
# https://docs.python.org/3/library/argparse.html#argparse.ArgumentParser.add_argument
# Entrypoint for the CLI. Parses arguments and dispatches to the appropriate command function.
def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="stockdrop")
    sub = parser.add_subparsers(dest="command", required=True)

    # Key generation
    sub.add_parser("keygen", help="print fresh random secrets").set_defaults(func=cmd_keygen)

    # Database initialisation with first admin
    init = sub.add_parser("init-db", help="create the schema and the first admin")
    init.add_argument("--admin-email", type=_email, required=True)
    init.add_argument("--admin-name", type=_name, required=True)
    init.add_argument("--admin-phone", type=_phone, required=True)
    init.set_defaults(func=cmd_init_db)

    # Development server
    serve = sub.add_parser("serve", help="run the development server")

    # Host and port
    serve.add_argument("--host", default="127.0.0.1", choices=["127.0.0.1", "0.0.0.0", "::1"])
    serve.add_argument("--port", type=_port, default=8000)
    serve.set_defaults(func=cmd_serve)

    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except config.ConfigError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2


# https://docs.python.org/3/library/__main__.html
if __name__ == "__main__":
    sys.exit(main())
