import os
import re
import time
import hmac
import sqlite3
import hashlib
import secrets
import getpass

# Protege os arquivos criados pelo programa no Linux
os.umask(0o077)

DB_PATH = "guardiao.db"
ITERATIONS = 600_000
SALT_SIZE = 16
PASSWORD_MIN = 12
PASSWORD_MAX = 128

# Controle simples de tentativas nesta execução
failed_attempts = {}

# Hash fictício para login de usuários inexistentes
DUMMY_SALT = bytes(SALT_SIZE)
DUMMY_HASH = bytes(32)


def connect_db():
    return sqlite3.connect(DB_PATH)


def init_db():
    with connect_db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                salt BLOB NOT NULL,
                password_hash BLOB NOT NULL,
                iterations INTEGER NOT NULL
            )
        """)

    os.chmod(DB_PATH, 0o600)


def validate_username(username):
    return bool(re.fullmatch(r"[a-zA-Z0-9_.-]{3,20}", username))


def validate_password(password):
    return PASSWORD_MIN <= len(password) <= PASSWORD_MAX


def hash_password(password, salt, iterations):
    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        iterations
    )


def register():
    print("\n=== CADASTRO ===")

    username = input("Crie um usuário: ").strip().lower()

    if not validate_username(username):
        print("Usuário inválido. Use 3 a 20 caracteres: letras, números, ponto, hífen ou _.")
        return

    password = getpass.getpass("Crie uma senha (mínimo 12 caracteres): ")
    confirmation = getpass.getpass("Confirme a senha: ")

    if not validate_password(password):
        print("A senha precisa ter entre 12 e 128 caracteres.")
        return

    if password != confirmation:
        print("As senhas não correspondem.")
        return

    salt = secrets.token_bytes(SALT_SIZE)
    password_hash = hash_password(password, salt, ITERATIONS)

    try:
        with connect_db() as conn:
            conn.execute(
                """INSERT INTO users
                   (username, salt, password_hash, iterations)
                   VALUES (?, ?, ?, ?)""",
                (username, salt, password_hash, ITERATIONS)
            )

        print("Cadastro realizado com sucesso!")

    except sqlite3.IntegrityError:
        print("Não foi possível cadastrar esse usuário.")


def login():
    print("\n=== LOGIN ===")

    username = input("Usuário: ").strip().lower()

    if not validate_username(username):
        print("Usuário ou senha incorretos.")
        return

    now = time.monotonic()
    failures, locked_until = failed_attempts.get(username, (0, 0))

    if now < locked_until:
        remaining = int(locked_until - now) + 1
        print(f"Muitas tentativas. Aguarde {remaining} segundos.")
        return

    password = getpass.getpass("Senha: ")

    with connect_db() as conn:
        result = conn.execute(
            """SELECT salt, password_hash, iterations
               FROM users WHERE username = ?""",
            (username,)
        ).fetchone()

    if result:
        salt, stored_hash, iterations = result
    else:
        salt, stored_hash, iterations = DUMMY_SALT, DUMMY_HASH, ITERATIONS

    candidate_hash = hash_password(password, salt, iterations)
    authenticated = result is not None and hmac.compare_digest(
        candidate_hash, stored_hash
    )

    if authenticated:
        failed_attempts.pop(username, None)
        print(f"Login realizado! Bem-vindo, {username}.")
    else:
        failures += 1

        if failures >= 5:
            failed_attempts[username] = (0, time.monotonic() + 30)
            print("Muitas tentativas. Aguarde 30 segundos.")
        else:
            failed_attempts[username] = (failures, 0)
            print("Usuário ou senha incorretos.")


def menu():
    init_db()

    while True:
        print("""
========================
       O GUARDIÃO
========================
1 - Cadastrar usuário
2 - Fazer login
3 - Sair
""")

        option = input("Escolha: ").strip()

        if option == "1":
            register()
        elif option == "2":
            login()
        elif option == "3":
            print("Encerrando o Guardião.")
            break
        else:
            print("Opção inválida.")


if __name__ == "__main__":
    try:
        menu()
    except KeyboardInterrupt:
        print("\nPrograma encerrado.")
