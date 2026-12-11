import sqlite3
conn = sqlite3.connect("users.db")
cursor = conn.cursor()

#SHOULD FLAG
#string joined with + passed into execute
username = input("enter username: ")
cursor.execute("SELECT * FROM users WHERE name = '" + username + "'")

#f-string passed into execute
cursor.execute(f"SELECT * FROM users WHERE name = '{username}'")

#variable built earlier then passed in
query = "SELECT * FROM users WHERE name = '" + username + "'"
cursor.execute(query)

#delete with variable joined
table = input("enter table: ")
cursor.execute("DELETE FROM " + table)

# f-string delete
cursor.execute(f"DELETE FROM {table}")

# insert with variable
email = input("enter email: ")
cursor.execute("INSERT INTO users VALUES ('" + username + "', '" + email + "')")



# variable built with f-string one line before - caught by variable tracing
query2 = f"SELECT * FROM users WHERE name = '{username}'"
cursor.execute(query2)

# built across multiple steps - known miss, see README Limitations
base = "SELECT * FROM users WHERE name = '"
full_query = base + username + "'"
cursor.execute(full_query)

# delete query built before execute - caught by variable tracing
delete_query = "DELETE FROM " + table
cursor.execute(delete_query)

#SHOULD NOT FLAG

# parameterized query with ?
cursor.execute("SELECT * FROM users WHERE name = ?", (username,))

# plain hardcoded string-safe
cursor.execute("SELECT * FROM users")
cursor.execute("DELETE FROM logs")

# parameterized with %s-safe
cursor.execute("SELECT * FROM users WHERE name = %s", (username,))

# two hardcoded strings joined-safe, no variable
cursor.execute("SELECT * FROM " + "users")

# variable built with f-string one line before - caught by variable tracing
query2 = f"SELECT * FROM users WHERE name = '{username}'"
cursor.execute(query2)

# built across multiple steps - known miss, see README Limitations
base = "SELECT * FROM users WHERE name = '"
full_query = base + username + "'"
cursor.execute(full_query)

# delete query built before execute - caught by variable tracing
delete_query = "DELETE FROM " + table
cursor.execute(delete_query)

# safe parameterized query stored in variable - should NOT flag
safe_query = "SELECT * FROM users WHERE name = ?"
cursor.execute(safe_query)


# dangerous query built first, then reassigned to safe value in both branches
# should NOT flag
delete_query = "DELETE FROM users WHERE name = '" + username + "'"
if True:
    delete_query = ""
else:
    delete_query = ""
cursor.execute(delete_query)
