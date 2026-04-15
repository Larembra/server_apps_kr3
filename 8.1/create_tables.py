from database import get_db_connection


def create_users_table():
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            password TEXT NOT NULL
        );
        """
    )

    conn.commit()
    conn.close()


if __name__ == "__main__":
    create_users_table()
    print("Table 'users' created (if it did not exist).")