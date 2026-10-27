import os
import sqlite3
# check 1 - obvious secrets
api_key = "sk-abc123realkey"
password = "mypassword123"
secret = "topsecretstuff"
token = "Bearer abc123token"

# check 2 - obvious unsafe eval and exec
user_input = input("enter something: ")
result = eval(user_input)
exec(user_input)

# check 3 - obvious risky shell
host = input("enter host: ")
os.system("ping " + host)

# check 4 - obvious unsafe file open
filename = input("enter filename: ")
open(filename)

path = input("enter path: ")
open(path, "r")

name = input("enter name: ")
open("uploads/" + name)

# check 5 - obvious sql injection
conn = sqlite3.connect("users.db")
cursor = conn.cursor()
username = input("enter username: ")
cursor.execute("SELECT * FROM users WHERE name = '" + username + "'")

# check 5 - sql injection via variable tracing
query = "SELECT * FROM users WHERE name = '" + username + "'"
cursor.execute(query)