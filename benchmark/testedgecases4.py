import os

# should flag- variable passed directly into open
filename = input("enter filename: ")
open(filename)

# should flag- variable passed as read mode
path = input("enter path: ")
open(path, "r")

# should flag- variable joined into a path
name = input("enter name: ")
open("uploads/" + name)

# should flag- f-string with variable inside open
folder = input("enter folder: ")
open(f"uploads/{folder}")

# should flag- variable passed as write mode
user_file = input("enter file to write: ")
open(user_file, "w")

# should NOT flag- plain hardcoded string
open("notes.txt")
open("data/file.csv", "r")
open("config.json")

# should NOT flag- basename used to clean input first
raw = input("enter filename: ")
safe = os.path.basename(raw)
open(safe)