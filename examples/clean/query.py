"""Parameterized query fixture."""


def find_account(cursor, account_id):
    cursor.execute("SELECT name FROM accounts WHERE id=?", (account_id,))
    return cursor.fetchone()
