import ast

# should flag - variable as argument
user_code = input("enter code: ")
eval(user_code)
exec(user_code)

# should flag - input() directly inside eval
eval(input("enter something: "))

# should flag - any expression that is not a plain string
data = "2 + 2"
eval(data)

# should NOT flag - hardcoded string
eval("2 + 2")
eval("len([1,2,3])")
exec("print('hello')")

# should NOT flag - eval with no arguments (won't crash checker)
# tricky - eval inside a function
def run_code(code):
    eval(code)