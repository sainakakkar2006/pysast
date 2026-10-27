import os
import sqlite3
# check 1 safe cases -these should not flag
my_variable = "hello"
api_key = os.environ.get("API_KEY")
password = os.environ.get("PASSWORD")
token_count = 100
secret = None

# check 2 safe cases -these should not flag
result = eval("2 + 2")
eval("len([1,2,3])")
exec("print('hello')")

# check 3 safe cases -these should not flag
os.system("clear")
os.system("ls -la")

# check 4 safe cases -these should not flag
open("notes.txt")
open("data/file.csv", "r")
open("config.json")
open("logs/app.log", "w")

# check 5 safe cases
conn = sqlite3.connect("users.db")
cursor = conn.cursor()
username = input("enter username: ")

# parameterized query with ?-safe
cursor.execute("SELECT * FROM users WHERE name = ?", (username,))

# plain hardcoded string-safe
cursor.execute("SELECT * FROM users")
# parameterized with %s- safe
cursor.execute("SELECT * FROM users WHERE name = %s", (username,))

# safe query stored in variable
safe_query = "SELECT * FROM users WHERE name = ?"
cursor.execute(safe_query)