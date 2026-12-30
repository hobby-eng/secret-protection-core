"""Test just the archived result parser without starting its build driver."""
import ast
import re
from pathlib import Path

source = Path("docs/audits/harnesses/0.5.0/AUD-102/late_key.py")
parsed = ast.parse(source.read_text())
body = [node for node in parsed.body if isinstance(node, ast.FunctionDef)
        and node.name in {"results", "loses_the_key"}]
assert len(body) == 2
name = "one Ctrl+Z during a command stops the job once at most"
parser = {"CHECK": name, "re": re}
exec(compile(ast.Module(body=body, type_ignores=[]), str(source), "exec"), parser)
immediate = f"""test {name} ... FAILED
assertion failed: AsInterrupt, immediate key: CommandEnd {{ code: 8 }}
  left: None
 right: Some(Interrupt)"""
accepted = parser["loses_the_key"](1, immediate)
print("immediate failure credited to the delayed phase", accepted)
assert not accepted
