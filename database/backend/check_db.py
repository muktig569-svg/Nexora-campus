import sqlite3
import os

DB_PATH = os.path.abspath(
    os.path.join(
        os.path.dirname(__file__),
        "..",
        "database",
        "student.db"
    )
)

conn = sqlite3.connect(DB_PATH)

print("DATABASE:", DB_PATH)
print("\nTABLES:")

tables = conn.execute("""
    SELECT name FROM sqlite_master
    WHERE type='table'
""").fetchall()

for table in tables:
    name = table[0]
    print("\nTABLE:", name)

    columns = conn.execute(
        f'PRAGMA table_info("{name}")'
    ).fetchall()

    for column in columns:
        print(" -", column[1], column[2])

conn.close()