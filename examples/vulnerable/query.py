"""Controlled query example for static scanning only."""


def find_account(cursor, account_id):
    cursor.execute(f"SELECT name FROM accounts WHERE id={account_id}")
    return cursor.fetchone()
