import os

# should flag - different casing
API_KEY = "sk-abc123"
Password = "mypass"
SECRET_TOKEN = "xyz789"

# should flag - word is in the middle of the name
my_api_key_value = "abc123"
db_password_hash = "notreallyhashed"

# should NOT flag - number assigned, not a string
token = 12345
secret = None
password = True

# should NOT flag - empty string (debatable but good to know)
api_key = ""

# should NOT flag - value comes from somewhere else
api_key = os.environ.get("API_KEY")
password = input("enter password: ")