import ast
import sys

SECRET_WORDS = ["password", "api_key", "secret", "token"]

SQL_KEYWORDS = ["select", "insert", "update", "delete", "drop", "where", "from"]

SEVERITY = {
    "secret": "HIGH",
    "eval": "HIGH",
    "shell": "HIGH",
    "file": "MEDIUM",
    "sql": "HIGH"
}

MESSAGES = {
    "secret_problem": "Do not put real passwords or keys directly in your code.",
    "secret_fix": "Use os.environ.get('YOUR_VARIABLE_NAME') instead.",

    "eval_problem": "You are passing a variable into eval() or exec().",
    "eval_detail": "If that variable came from user input, they can run any code they want.",
    "eval_fix": "Use ast.literal_eval() for plain literals; for math, parse it yourself.",

    "shell_problem": "You are passing a variable into a shell command.",
    "shell_detail": "If that variable has user input in it, an attacker can",
    "shell_detail2": "add a semicolon and run a second command on your computer.",
    "shell_fix": "Use subprocess.run(['command', argument]) instead.",
    "subprocess_problem": "You are building a subprocess command out of a variable.",
    "subprocess_detail": "Without shell=True Python treats the whole string as one program",
    "subprocess_detail2": "name, so this breaks; add shell=True and it becomes injectable.",
    "subprocess_fix": "Pass a list instead: subprocess.run(['command', argument]).",

    "file_problem": "You are passing a variable directly into open().",
    "file_detail": "A user could type ../../etc/passwd to read files",
    "file_detail2": "outside your project folder.",
    "file_fix": "Use os.path.basename(filename) to clean the input first.",

    "sql_problem": "You are building a database query using a variable.",
    "sql_detail": "An attacker can type special characters to break out of the query",
    "sql_detail2": "and read, delete, or modify your entire database.",
    "sql_fix": "Use parameterized queries: cursor.execute('SELECT * FROM t WHERE x = ?', (value,))"
}


class MyChecker(ast.NodeVisitor):

    def __init__(self):
        # stores variable names that were assigned input() anywhere in the file
        self.input_vars = []
        self.unsafe_sql_vars = []
        # stores all findings so we can print a summary at the end
        self.findings = []

    def add_finding(self, line, check_type, title):
        # adds a finding to the list with its severity
        self.findings.append({
            "line": line,
            "type": check_type,
            "title": title,
            "severity": SEVERITY[check_type]
        })

    def looks_like_sql(self, node):
        try:
            node_text = ast.unparse(node).lower()
            for keyword in SQL_KEYWORDS:
                if keyword in node_text:
                    return True
        except Exception:
            pass
        return False

    def visit_Assign(self, node):
        # runs on every assignment line in the file
        for target in node.targets:
            if isinstance(target, ast.Name):
                name = target.id.lower()
                value = node.value

                for word in SECRET_WORDS:
                    if word in name:
                        # checks if the value is a plain string literal
                        if isinstance(value, ast.Constant):
                            if isinstance(value.value, str):
                                print(
                                    f"Line {node.lineno} [{SEVERITY['secret']}]: Possible hardcoded secret in variable '{target.id}'")
                                print(f"  {MESSAGES['secret_problem']}")
                                print(f"  {MESSAGES['secret_fix']}")
                                print()
                                self.add_finding(node.lineno, "secret", f"Hardcoded secret in '{target.id}'")

                # checks if this variable was assigned input()
                if isinstance(value, ast.Call):
                    if isinstance(value.func, ast.Name):
                        if value.func.id == "input":
                            self.input_vars.append(target.id)

            # checks if this variable is being assigned a dangerous sql string
                if isinstance(value, ast.BinOp) or isinstance(value, ast.JoinedStr):
                    if self.looks_like_sql(value):
                        if target.id not in self.unsafe_sql_vars:
                            self.unsafe_sql_vars.append(target.id)

            # checks if a previously dangerous variable is being reassigned a safe value
                elif isinstance(value, ast.Constant):
                    if target.id in self.unsafe_sql_vars:
                        self.unsafe_sql_vars.remove(target.id)

        self.generic_visit(node)


    def visit_Call(self, node):

        # check 2- flags eval() and exec() (when the argument is not a hardcoded string)
        if isinstance(node.func, ast.Name):
            if node.func.id in ["eval", "exec"]:
                if node.args:
                    arg = node.args[0]
                    # hardcoded string argument is safe, skip it
                    if isinstance(arg, ast.Constant):
                        pass
                    else:
                        print(f"Line {node.lineno} [{SEVERITY['eval']}]: Unsafe use of {node.func.id}()")
                        print(f"  {MESSAGES['eval_problem']}")
                        print(f"  {MESSAGES['eval_detail']}")
                        print(f"  {MESSAGES['eval_fix']}")
                        print()
                        self.add_finding(node.lineno, "eval", f"Unsafe {node.func.id}()")

        # check 3- flags shell commands with variable arguments
        if isinstance(node.func, ast.Attribute):

            # flags os.system() when the argument is not a hardcoded string
            if node.func.attr == "system":
                if isinstance(node.func.value, ast.Name):
                    if node.func.value.id == "os":
                        if node.args:
                            arg = node.args[0]
                            # hardcoded string argument is safe, skip it basically
                            if isinstance(arg, ast.Constant):
                                pass
                            else:
                                # variable argument
                                print(f"Line {node.lineno} [{SEVERITY['shell']}]: Risky os.system() call")
                                print(f"  {MESSAGES['shell_problem']}")
                                print(f"  {MESSAGES['shell_detail']}")
                                print(f"  {MESSAGES['shell_detail2']}")
                                print(f"  {MESSAGES['shell_fix']}")
                                print()
                                self.add_finding(node.lineno, "shell", "Risky os.system() call")

            # flags subprocess.run() and subprocess.call() when the argument is not safe
            if node.func.attr in ["run", "call"]:
                if isinstance(node.func.value, ast.Name):
                    if node.func.value.id == "subprocess":
                        if node.args:
                            arg = node.args[0]
                            # list form is the safe way to call subprocess, skip it
                            if isinstance(arg, ast.List):
                                pass
                            # hardcoded string argument is safe, skip it
                            elif isinstance(arg, ast.Constant):
                                pass
                            else:
                                print(
                                    f"Line {node.lineno} [{SEVERITY['shell']}]: Risky subprocess.{node.func.attr}() call")
                                print(f"  {MESSAGES['subprocess_problem']}")
                                print(f"  {MESSAGES['subprocess_detail']}")
                                print(f"  {MESSAGES['subprocess_detail2']}")
                                print(f"  {MESSAGES['subprocess_fix']}")
                                print()
                                self.add_finding(node.lineno, "shell", f"Risky subprocess.{node.func.attr}() call")

            # check 5- flags cursor.execute() when the query is built with a variable
            if node.func.attr == "execute":
                if node.args:
                    arg = node.args[0]

                    if isinstance(arg, ast.Constant):
                        pass

                    elif isinstance(arg, ast.JoinedStr):
                        print(f"Line {node.lineno} [{SEVERITY['sql']}]: Possible SQL injection")
                        print(f"  {MESSAGES['sql_problem']}")
                        print(f"  {MESSAGES['sql_detail']}")
                        print(f"  {MESSAGES['sql_detail2']}")
                        print(f"  {MESSAGES['sql_fix']}")
                        print()
                        self.add_finding(node.lineno, "sql", "Possible SQL injection")

                    elif isinstance(arg, ast.BinOp):
                        print(f"Line {node.lineno} [{SEVERITY['sql']}]: Possible SQL injection")
                        print(f"  {MESSAGES['sql_problem']}")
                        print(f"  {MESSAGES['sql_detail']}")
                        print(f"  {MESSAGES['sql_detail2']}")
                        print(f"  {MESSAGES['sql_fix']}")
                        print()
                        self.add_finding(node.lineno, "sql", "Possible SQL injection")

                    elif isinstance(arg, ast.Name):
                        if arg.id in self.unsafe_sql_vars:
                            print(f"Line {node.lineno} [{SEVERITY['sql']}]: Possible SQL injection")
                            print(f"  {MESSAGES['sql_problem']}")
                            print(f"  {MESSAGES['sql_detail']}")
                            print(f"  {MESSAGES['sql_detail2']}")
                            print(f"  {MESSAGES['sql_fix']}")
                            print()
                            self.add_finding(node.lineno, "sql", "Possible SQL injection")

        # check 4- flags open() when the argument came from input()
        if isinstance(node.func, ast.Name):
            if node.func.id == "open":
                if node.args:
                    arg = node.args[0]
                    if isinstance(arg, ast.Constant):
                        pass

                    # variable- check if it came from input() earlier
                    elif isinstance(arg, ast.Name):
                        if arg.id in self.input_vars:
                            print(f"Line {node.lineno} [{SEVERITY['file']}]: Unsafe file open()")
                            print(f"  {MESSAGES['file_problem']}")
                            print(f"  {MESSAGES['file_detail']}")
                            print(f"  {MESSAGES['file_detail2']}")
                            print(f"  {MESSAGES['file_fix']}")
                            print()
                            self.add_finding(node.lineno, "file", "Unsafe file open()")

                    # f-string with variable inside
                    elif isinstance(arg, ast.JoinedStr):
                        print(f"Line {node.lineno} [{SEVERITY['file']}]: Unsafe file open()")
                        print(f"  {MESSAGES['file_problem']}")
                        print(f"  {MESSAGES['file_detail']}")
                        print(f"  {MESSAGES['file_detail2']}")
                        print(f"  {MESSAGES['file_fix']}")
                        print()
                        self.add_finding(node.lineno, "file", "Unsafe file open()")

                    #two things joined with +
                    elif isinstance(arg, ast.BinOp):
                        print(f"Line {node.lineno} [{SEVERITY['file']}]: Unsafe file open()")
                        print(f"  {MESSAGES['file_problem']}")
                        print(f"  {MESSAGES['file_detail']}")
                        print(f"  {MESSAGES['file_detail2']}")
                        print(f"  {MESSAGES['file_fix']}")
                        print()
                        self.add_finding(node.lineno, "file", "Unsafe file open()")

        self.generic_visit(node)

    def print_summary(self, filename):

        if not self.findings:
            print("=" * 50)
            print("Scan complete. No issues found.")
            print("=" * 50)
            return

        high_count = 0
        medium_count = 0
        low_count = 0

        for finding in self.findings:
            if finding["severity"] == "HIGH":
                high_count += 1
            elif finding["severity"] == "MEDIUM":
                medium_count += 1
            elif finding["severity"] == "LOW":
                low_count += 1

        print("=" * 50)
        print(f"Scan complete. Found {len(self.findings)} issue(s) in {filename}:")
        print()

        if high_count > 0:
            print(f"  {high_count} HIGH risk issue(s)")
        if medium_count > 0:
            print(f"  {medium_count} MEDIUM risk issue(s)")
        if low_count > 0:
            print(f"  {low_count} LOW risk issue(s)")

        print()
        print("Issues found:")
        for finding in self.findings:
            print(f"  Line {finding['line']} [{finding['severity']}]: {finding['title']}")

        print("=" * 50)


def main():
    # reads the filename from the command line
    if len(sys.argv) != 2:
        print("usage: python checker.py <file.py>")
        sys.exit(2)
    filename = sys.argv[1]

    with open(filename, "r") as f:
        code = f.read()
    tree = ast.parse(code)
    checker = MyChecker()
    checker.visit(tree)
    checker.print_summary(filename)


if __name__ == "__main__":
    main()
