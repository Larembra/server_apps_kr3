from database import get_db_connection


def create_todos_table():
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS todos (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            description TEXT NOT NULL,
            completed BOOLEAN NOT NULL DEFAULT 0
        );
        """
    )

    conn.commit()
    conn.close()


if __name__ == "__main__":
    create_todos_table()
    print("Table 'todos' created (if it did not exist).")