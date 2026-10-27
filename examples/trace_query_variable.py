import sqlite3

conn = sqlite3.connect("users.db")
cursor = conn.cursor()
username = input("username: ")

query = "SELECT * FROM users WHERE name = '" + username + "'"
cursor.execute(query)
