# PySAST

A static analyzer for beginner Python code. It reads a file without running it, finds five common security mistakes, and explains each one in plain English with the fix.

<p>
  <a href="https://github.com/sainakakkar2006/pysast/actions/workflows/tests.yml"><img alt="tests" src="https://github.com/sainakakkar2006/pysast/actions/workflows/tests.yml/badge.svg"></a>
  <a href=".github/workflows/tests.yml"><img alt="Python 3.10+" src="https://img.shields.io/badge/python-3.10%2B-blue?style=flat-square"></a>
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/license-MIT-green?style=flat-square"></a>
</p>

<p align="center">
  <img src="docs/images/finding.svg" width="760" alt="A query built from user input on line 7 is passed to cursor.execute on line 8. The checker prints: Line 8 HIGH, possible SQL injection, why it is dangerous, and the parameterized query to use instead.">
</p>

**96% precision and 96% recall on 52 labeled lines** in 8 benchmark files I wrote (50 caught, 2 missed, 2 false alarms). Standard library only. The misses are listed under [Limitations](#limitations).

## Why I built this

I built it in a summer independent study at Cal Poly (CSC 400, Summer 2026). Bandit already exists and is what a professional team should use, but its output assumes you already know the vocabulary. A first-year student who sees [`B602:subprocess_popen_with_shell_equals_true`](https://bandit.readthedocs.io/en/latest/plugins/b602_subprocess_popen_with_shell_equals_true.html) learns nothing from it. This checker covers fewer cases and explains each one so a beginner can fix it. It is being adopted into Cal Poly's core curriculum.

The mistakes it looks for are not niche ones:

- Four of the five checks map to entries in the [2025 CWE Top 25 Most Dangerous Software Weaknesses](https://cwe.mitre.org/top25/archive/2025/2025_cwe_top25.html): SQL injection is #2, path traversal #6, OS command injection #9 and code injection #10 (CWE-94, the parent of the eval injection entry in the table below).
- In the [OWASP Top 10 (2021), A03 Injection](https://owasp.org/Top10/A03_2021-Injection/), 94% of the applications were tested for some form of injection, with a max incidence rate of 19%.
- Students now write a lot of code with AI assistants. In [Asleep at the Keyboard?](https://arxiv.org/abs/2108.09293) (Pearce et al., IEEE S&P 2022), about 40% of the 1,689 programs GitHub Copilot produced for scenarios built around high-risk CWEs were vulnerable.

## What it checks

| Check | Flags | Does not flag | Severity | CWE |
|---|---|---|---|---|
| Hardcoded secret | `api_key = "sk-..."` when the name contains password, api_key, secret or token | `os.environ.get(...)`, numbers, `None` | HIGH | [798](https://cwe.mitre.org/data/definitions/798.html) |
| eval / exec | `eval(user_input)` | `eval("2 + 2")` on a constant | HIGH | [95](https://cwe.mitre.org/data/definitions/95.html) |
| Shell injection | `os.system(cmd)`, `subprocess.run("ping " + host)` | List form: `subprocess.run(["ping", host])` | HIGH | [78](https://cwe.mitre.org/data/definitions/78.html) |
| SQL injection | Query built with `+` or an f-string inside `cursor.execute`, or in a variable passed to it | Parameterized queries with `?` or `%s` | HIGH | [89](https://cwe.mitre.org/data/definitions/89.html) |
| Unsafe file path | `open(path)` when `path` came from `input()`, or a built path | `open("notes.txt")` | MEDIUM | [22](https://cwe.mitre.org/data/definitions/22.html) |

It works on the syntax tree from Python's `ast` module, not on raw text. That is what lets it tell `api_key = "sk-abc"` apart from `api_key = os.environ.get("API_KEY")`:

<p align="center">
  <img src="docs/images/flagged-vs-safe.svg" width="760" alt="Three pairs of lines. Reported: a hardcoded api_key string (line 5), subprocess.run with a string and shell=True (line 9), and a SQL query joined with + inside cursor.execute (line 15). Not reported: api_key from os.environ.get (line 6), subprocess.run with a list (line 10), and a parameterized query (line 16).">
</p>

Every pair is in [`examples/flagged_vs_safe.py`](examples/flagged_vs_safe.py). Running the checker on it reports lines 5, 9 and 15 and nothing else.

## Quick start

Python 3.10+, no installs needed to run it.

```bash
python checker.py benchmark/testbad.py     # scan a file
python benchmark/score.py                  # score against the labeled benchmark
pip install pytest && pytest               # run the tests
```

### Example output

```
$ python checker.py examples/trace_query_variable.py
Line 8 [HIGH]: Possible SQL injection
  You are building a database query using a variable.
  An attacker can type special characters to break out of the query
  and read, delete, or modify your entire database.
  Use parameterized queries: cursor.execute('SELECT * FROM t WHERE x = ?', (value,))

==================================================
Scan complete. Found 1 issue(s) in examples/trace_query_variable.py:

  1 HIGH risk issue(s)

Issues found:
  Line 8 [HIGH]: Possible SQL injection
==================================================
```

## How it works

The whole checker is one `ast.NodeVisitor` in `checker.py`. It walks the tree once, top to bottom.

```mermaid
graph LR
  A[Python file] --> B[ast.parse<br/>syntax tree]
  B --> C[visit_Assign<br/>secrets, input variables,<br/>SQL query variables]
  B --> D[visit_Call<br/>eval, exec, shell,<br/>execute, open]
  C -- names it remembers --> D
  D --> E[warning per line<br/>+ summary]
```

`visit_Assign` does two jobs. It flags a string literal assigned to a name like `password`, and it remembers names for later: any variable assigned from `input()`, and any variable built with `+` or an f-string whose text contains an SQL keyword. `visit_Call` then uses those lists. That is how `cursor.execute(query)` gets reported even though the dangerous part is on the line above.

```mermaid
flowchart TD
  A["line 5: username = input(...)"] -->|name saved as user input| B
  B["line 7: query = 'SELECT ... ' + username"] -->|built with + and has an SQL keyword| M[(query marked unsafe)]
  M --> C["line 8: cursor.execute(query)"]
  C --> W[HIGH: Possible SQL injection]
  M -. later assigned a constant .-> X[mark removed, so a later execute is not reported]
```

The dotted path is also where it goes wrong. The marks are by name for the whole file, with no control flow, so a reset inside an `if` clears the mark for every path. See `examples/limitation_reassigned_query.py`.

## Benchmark

The `benchmark/` folder has eight files. Most pair a dangerous line with a safe version of the same construct, so a checker has to understand context instead of matching keywords. `labels.json` lists every line that should be flagged (52 in total), following the comments in each file.

<p align="center">
  <img src="docs/images/benchmark.svg" width="760" alt="Per-file results from benchmark/score.py. All labeled lines caught in seven files. testedgecases5.py: 10 of 12 caught, lines 37 and 65 missed. False alarms on testedgecases1.py line 18 and testedgecases5.py line 56. Precision, recall and F1 are all 96%.">
</p>

<details>
<summary>Raw output of <code>python benchmark/score.py</code></summary>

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

</details>

The two misses and the two false alarms are the most useful part of that output, so they are listed under Limitations instead of hidden.

For my CSC 321 final report I gave the same written spec to ChatGPT, Claude and Gemini and scored their checkers next to mine on the July version of this benchmark (44 labeled lines). Mine caught all 44 with 1 false alarm. ChatGPT and Claude also caught all 44 but raised 4 and 3 false alarms. Gemini raised 1 but missed all 12 file-path cases. The files gained more variable-tracing cases after that, which is why the numbers above are different.

## Limitations

This is a teaching tool. These are the cases I know it gets wrong:

- **Queries built in several steps are missed.** In `testedgecases5.py` lines 35 to 37, `full_query = base + username + "'"` has no SQL keyword in it (the keyword is in `base`), so the variable is never marked unsafe. Line 65 is the same pattern.
- **Tracing is by name, for the whole file, with no control flow.** In `examples/limitation_reassigned_query.py`, a query built from user input is reset to `""` inside an `if`, and the checker forgets it was ever unsafe, so the `execute` after the `if` is not flagged.
- **An empty string is still reported as a secret** (`api_key = ""`, `testedgecases1.py` line 18).
- **Joining two constants is reported as SQL injection** (`cursor.execute("SELECT * FROM " + "users")`, `testedgecases5.py` line 56). Any `+` inside `execute` is treated as unsafe.
- **Only `input()` counts as user input.** Values from `sys.argv`, web frameworks, files or functions are not tracked, and neither are values that cross function boundaries.
- **It is static.** It cannot see anything that is not in the code, such as instructions planted for an AI coding agent in repository files.

## Project layout

```
checker.py              # the whole checker: rules, messages, AST visitor, CLI
benchmark/              # 8 labeled test files, labels.json, score.py
examples/               # a traced case, a known miss, and flagged vs safe pairs
tests/test_checker.py   # unit tests per check + a benchmark regression test
docs/images/            # the diagrams in this README
```

## Additional notes

- Severity is fixed per check (see `SEVERITY` in `checker.py`), not computed per finding.
- The benchmark test in `tests/` pins today's results, including the known misses, so any change that makes the checker better or worse shows up in CI.
- CI runs the tests and the benchmark on Python 3.10, 3.12 and 3.13.

## License

MIT. See [LICENSE](LICENSE).
