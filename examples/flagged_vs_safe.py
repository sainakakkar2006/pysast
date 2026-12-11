import os
import sqlite3
import subprocess

api_key = "sk-abc123realkey"
api_key = os.environ.get("API_KEY")

host = input("host: ")
subprocess.run("ping " + host, shell=True)
subprocess.run(["ping", host])

conn = sqlite3.connect("users.db")
cursor = conn.cursor()
username = input("username: ")
cursor.execute("SELECT * FROM users WHERE name = '" + username + "'")
cursor.execute("SELECT * FROM users WHERE name = ?", (username,))
