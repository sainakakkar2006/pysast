<!--
  README.md
-->

<p align="center">
  <!-- BADGES:START -->
  <a href="https://github.com/sainakakkar2006/security-code-checker/actions/workflows/tests.yml"><img alt="tests" src="https://github.com/sainakakkar2006/security-code-checker/actions/workflows/tests.yml/badge.svg"></a>
  <a href="#"><img alt="Python" src="https://img.shields.io/badge/python-3.9%2B-blue"></a>
  <a href="#"><img alt="Dependencies" src="https://img.shields.io/badge/dependencies-none-lightgrey"></a>
  <a href="#"><img alt="License" src="https://img.shields.io/badge/license-MIT-green"></a>
  <!-- BADGES:END -->
</p>

# security-code-checker

Author: Saina Kakkar

### Project Description
A static analyzer that reads a Python file without running it and warns
about five security mistakes that show up all the time in beginner code.
Every warning gives the line number, what the problem is, why it is
dangerous, and what to write instead.

I built it in a summer independent study at Cal Poly (CSC 400, Summer
2026). Bandit already exists and is what a professional team should use,
but its output assumes you already know the vocabulary. A first-year
student who sees `B602:subprocess_popen_with_shell_equals_true` learns
nothing from it. This checker covers fewer cases and explains each one in
plain English.

```mermaid
graph LR
  A[Python file] --> B[ast.parse<br/>syntax tree]
  B --> C[visit_Assign<br/>secrets, input() and SQL variables]
  B --> D[visit_Call<br/>eval, shell, SQL, open]
  C --> D
  D --> E[Warnings + summary]
```

## What It Checks

| Check | Flags | Does not flag | Severity |
|---|---|---|---|
| Hardcoded secret | `api_key = "sk-..."` when the name contains password, api_key, secret or token | `os.environ.get(...)`, numbers, `None` | HIGH |
| eval / exec | `eval(user_input)` | `eval("2 + 2")` on a constant | HIGH |
| Shell injection | `os.system(cmd)`, `subprocess.run("ping " + host)` | List form: `subprocess.run(["ping", host])` | HIGH |
| SQL injection | Query built with `+` or an f-string inside `cursor.execute`, or in a variable passed to it | Parameterized queries with `?` or `%s` | HIGH |
| Unsafe file path | `open(path)` when `path` came from `input()`, or a built path | `open("notes.txt")` | MEDIUM |

It works on the syntax tree from Python's `ast` module, not on raw text.
That is what lets it tell `api_key = "sk-abc"` apart from
`api_key = os.environ.get("API_KEY")`.

## Quick Start

1. **Run it on a file** (Python 3.9+, no installs needed):

   ```bash
   python checker.py benchmark/testbad.py
   ```

2. **Score it against the labeled benchmark:**

   ```bash
   python benchmark/score.py
   ```

3. **Run the tests:**

   ```bash
   pip install pytest
   pytest
   ```

### Example Output

```
Line 8 [HIGH]: Possible SQL injection
  You are building a database query using a variable.
  An attacker can type special characters to break out of the query
  and read, delete, or modify your entire database.
  Use parameterized queries: cursor.execute('SELECT * FROM t WHERE x = ?', (value,))

==================================================
Scan complete. Found 1 issue(s) in examples/trace_query_variable.py:
```

## Benchmark

The `benchmark/` folder has eight files. Most pair a dangerous line with a
safe version of the same construct, so a checker has to understand context
instead of matching keywords. `labels.json` lists every line that should be
flagged (52 in total), following the comments in each file.

```
$ python benchmark/score.py
testbad.py           TP 12  FP []  FN []
testsafe.py          TP  0  FP []  FN []
mixedcheck.py        TP  9  FP []  FN []
testedgecases1.py    TP  5  FP [18]  FN []
testedgecases2.py    TP  5  FP []  FN []
testedgecases3.py    TP  4  FP []  FN []
testedgecases4.py    TP  5  FP []  FN []
testedgecases5.py    TP 10  FP [56]  FN [37, 65]

TP 50  FP 2  FN 2
precision 96%  recall 96%  F1 96%
```

The two misses and the two false alarms are the most useful part of that
output, so they are listed under Limitations instead of hidden.

For my CSC 321 final report I gave the same written spec to ChatGPT,
Claude and Gemini and scored their checkers next to mine on the July
version of this benchmark (44 labeled lines). Mine caught all 44 with 1
false alarm; ChatGPT and Claude also caught all 44 but raised 4 and 3
false alarms; Gemini raised 1 but missed all 12 file-path cases. The files
gained more variable-tracing cases after that, which is why the numbers
above are different.

## Limitations

This is a teaching tool. These are the cases I know it gets wrong:

- **Queries built in several steps are missed.** In `testedgecases5.py`
  lines 35 to 37, `full_query = base + username + "'"` has no SQL keyword
  in it (the keyword is in `base`), so the variable is never marked unsafe.
- **Tracing is by name, for the whole file, with no control flow.** In
  `examples/limitation_reassigned_query.py`, a query built from user input
  is reset to `""` inside an `if`, and the checker forgets it was ever
  unsafe, so the `execute` after the `if` is not flagged.
- **An empty string is still reported as a secret** (`api_key = ""`,
  `testedgecases1.py` line 18).
- **Joining two constants is reported as SQL injection**
  (`cursor.execute("SELECT * FROM " + "users")`, `testedgecases5.py`
  line 56). Any `+` inside `execute` is treated as unsafe.
- **Only `input()` counts as user input.** Values from `sys.argv`, web
  frameworks, files or functions are not tracked, and neither are values
  that cross function boundaries.
- **It is static.** It cannot see anything that is not in the code, such
  as instructions planted for an AI coding agent in repository files.

## Project Layout

```
checker.py              # the whole checker: rules, messages, AST visitor, CLI
benchmark/              # 8 labeled test files, labels.json, score.py
examples/               # small files that show a traced case and a known miss
tests/test_checker.py   # unit tests per check + a benchmark regression test
```

## Additional Notes

- Severity is fixed per check (see `SEVERITY` in `checker.py`), not
  computed per finding.
- The benchmark test in `tests/` pins today's results, including the known
  misses, so any change that makes the checker better or worse shows up in
  CI.
