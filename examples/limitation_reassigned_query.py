import sqlite3

conn = sqlite3.connect("users.db")
cursor = conn.cursor()
username = input("username: ")

delete_query = "DELETE FROM users WHERE name = '" + username + "'"

if username == "admin":
    delete_query = ""

cursor.execute(delete_query)