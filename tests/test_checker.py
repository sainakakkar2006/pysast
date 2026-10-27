import ast
import contextlib
import io
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "benchmark"))

from checker import MyChecker  # noqa: E402
import score  # noqa: E402


def scan(source):
    checker = MyChecker()
    with contextlib.redirect_stdout(io.StringIO()):
        checker.visit(ast.parse(source))
    return [(f["line"], f["type"]) for f in checker.findings]


def test_hardcoded_secret_is_flagged():
    assert scan('api_key = "sk-abc123"') == [(1, "secret")]


def test_secret_from_environment_is_not_flagged():
    assert scan('import os\napi_key = os.environ.get("API_KEY")') == []


def test_eval_on_variable_is_flagged_but_constant_is_not():
    assert scan('x = input()\neval(x)\neval("2 + 2")') == [(2, "eval")]


def test_shell_string_is_flagged_but_list_form_is_not():
    source = (
        "import subprocess\n"
        "host = input()\n"
        'subprocess.run("ping " + host)\n'
        'subprocess.run(["ping", host])\n'
    )
    assert scan(source) == [(3, "shell")]


def test_sql_built_into_execute_is_flagged_but_parameterized_is_not():
    source = (
        "name = input()\n"
        "cursor.execute(\"SELECT * FROM users WHERE name = '\" + name + \"'\")\n"
        'cursor.execute("SELECT * FROM users WHERE name = ?", (name,))\n'
    )
    assert scan(source) == [(2, "sql")]


def test_sql_query_variable_is_traced_to_execute():
    source = (
        "name = input()\n"
        "query = f\"SELECT * FROM users WHERE name = '{name}'\"\n"
        "cursor.execute(query)\n"
    )
    assert scan(source) == [(3, "sql")]


def test_open_on_user_input_is_flagged():
    assert scan("path = input()\nopen(path)\nopen('notes.txt')") == [(2, "file")]


def test_benchmark_score_does_not_regress():
    rows = score.score()
    tp = sum(row["tp"] for row in rows)
    fp = {(row["file"], line) for row in rows for line in row["fp"]}
    fn = {(row["file"], line) for row in rows for line in row["fn"]}
    assert tp == 50
    # known misses and false alarms, explained in the README
    assert fp == {("testedgecases1.py", 18), ("testedgecases5.py", 56)}
    assert fn == {("testedgecases5.py", 37), ("testedgecases5.py", 65)}


def test_cli_prints_summary():
    result = subprocess.run(
        [sys.executable, os.path.join(ROOT, "checker.py"), os.path.join(ROOT, "benchmark", "testsafe.py")],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0
    assert "No issues found" in result.stdout
