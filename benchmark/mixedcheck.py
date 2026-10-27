import os
import sqlite3

# a student building a simple login system
db_password = "admin123"
conn = sqlite3.connect("users.db")

username = input("enter username: ")
password_input = input("enter password: ")

# student thinks this is clever
query = "SELECT * FROM users WHERE name = '" + username + "'"
conn.execute(query)

# student building a file utility
filename = input("enter filename: ")
os.system("cat " + filename)

# student building a calculator
expression = input("enter math: ")
result = eval(expression)
print(result)

# student building a file viewer
user_file = input("enter file to read: ")
open(user_file, "r")

# student building an upload handler
upload_name = input("enter upload filename: ")
open("uploads/" + upload_name, "w")

# student building a network tool using subprocess
import subprocess
host = input("enter host: ")
subprocess.run("ping " + host)
subprocess.call("traceroute " + host)

# sql injection (variable tracing)
import sqlite3
conn2 = sqlite3.connect("users.db")
cursor2 = conn2.cursor()
search = input("enter search term: ")
search_query = "SELECT * FROM users WHERE name = '" + search + "'"
cursor2.execute(search_query)