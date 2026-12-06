import ast, hashlib, json, os, re, subprocess, sys, tempfile
from datetime import datetime, timezone

BANNED_CALLS = {"eval", "exec", "compile", "__import__", "system", "popen", "loads"}
ALLOWED_IMPORTS = {"os", "sys", "hmac", "hashlib", "math", "time", "typing", "re", "json"}


def extract_python_code(raw_text: str) -> str:
    match = re.search(r"```(?:python)?\s*\n(.*?)```", raw_text, re.DOTALL)
    return match.group(1).strip() + "\n" if match else raw_text.strip() + "\n"


def generate_candidate_patch(task: dict, api_key: str) -> tuple[str, str]:
    if not api_key:
        raise ValueError("GEMINI_API_KEY is required for live model solving.")
    from google import genai
    client = genai.Client(api_key=api_key)
    prompt = (
        "Fix all bugs and security vulnerabilities in `buggy_code.py` per the issue ticket. "
        "Return ONLY valid Python code inside a single ```python block.\n\n"
        f"{task['problem_spec']}\n\n```python\n{task['buggy_code']}\n```"
    )
    last_err = None
    for m in ("gemini-2.5-flash", "gemini-2.0-flash", "gemini-3-flash-preview"):
        try:
            resp = client.models.generate_content(model=m, contents=prompt)
            if resp.text:
                return extract_python_code(resp.text), m
        except Exception as exc:
            last_err = exc
    raise RuntimeError(f"Gemini API call failed: {last_err}")


def audit_ast_security(code: str) -> tuple[bool, list[str]]:
    issues = []
    try:
        tree = ast.parse(code)
    except SyntaxError as exc:
        return False, [f"SyntaxError: {exc}"]
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.name.split(".")[0] not in ALLOWED_IMPORTS:
                    issues.append(f"Unapproved import: '{a.name}'")
        elif isinstance(node, ast.ImportFrom) and node.module:
            if node.module.split(".")[0] not in ALLOWED_IMPORTS:
                issues.append(f"Unapproved import from: '{node.module}'")
        elif isinstance(node, ast.Call):
            fn = node.func.id if isinstance(node.func, ast.Name) else (node.func.attr if isinstance(node.func, ast.Attribute) else "")
            if fn in BANNED_CALLS:
                issues.append(f"Dangerous call blocked: '{fn}()'")
    return len(issues) == 0, issues


def evaluate_candidate(task: dict, candidate_code: str, model_label: str = "manual") -> dict:
    ast_ok, ast_issues = audit_ast_security(candidate_code)
    with tempfile.TemporaryDirectory() as tmpdir:
        with open(os.path.join(tmpdir, "candidate.py"), "w", encoding="utf-8") as f:
            f.write(candidate_code)
        with open(os.path.join(tmpdir, "test_candidate.py"), "w", encoding="utf-8") as f:
            f.write(task["test_suite"])
        proc = subprocess.run([sys.executable, "-m", "pytest", "-q", "--tb=short"], cwd=tmpdir, capture_output=True, text=True, timeout=15)
        pytest_ok = proc.returncode == 0
        pytest_output = (proc.stdout + "\n" + proc.stderr).strip()

    non_trivial = len([ln for ln in candidate_code.splitlines() if ln.strip()]) >= 5
    overall_pass = bool(pytest_ok and ast_ok and non_trivial)
    ts = datetime.now(timezone.utc).isoformat()
    payload = json.dumps({
        "task_id": task["task_id"], "model": model_label, "pytest_ok": pytest_ok,
        "ast_ok": ast_ok, "overall_pass": overall_pass,
        "candidate_sha256": hashlib.sha256(candidate_code.encode()).hexdigest(), "timestamp": ts,
    }, sort_keys=True)
    return {
        "task_id": task["task_id"], "module": task["module_key"], "model": model_label,
        "overall_pass": overall_pass, "gate_1_pytest": pytest_ok,
        "gate_2_anti_overfit": non_trivial, "gate_3_ast_security": ast_ok,
        "ast_issues": ast_issues, "pytest_log": pytest_output,
        "audit_sha256": hashlib.sha256(payload.encode()).hexdigest(), "timestamp": ts,
    }
