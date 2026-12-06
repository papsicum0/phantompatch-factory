import ast, copy, difflib, hashlib, random
from datetime import datetime, timezone
from seeds import SEED_MODULES


class FaultSurgeryTransformer(ast.NodeTransformer):
    def __init__(self, rng: random.Random):
        self.rng = rng
        self.mutations = []

    def visit_Compare(self, node: ast.Compare):
        self.generic_visit(node)
        if len(node.ops) == 1:
            op = node.ops[0]
            if isinstance(op, ast.GtE) and self.rng.random() < 0.75:
                node.ops[0] = ast.Gt()
                self.mutations.append(f"Line {node.lineno}: Weakened '>=' check to '>'")
            elif isinstance(op, ast.NotEq) and self.rng.random() < 0.75:
                node.ops[0] = ast.Eq()
                self.mutations.append(f"Line {node.lineno}: Inverted '!=' guard to '=='")
        return node

    def visit_Call(self, node: ast.Call):
        self.generic_visit(node)
        if isinstance(node.func, ast.Name) and node.func.id == "min" and len(node.args) == 2:
            if self.rng.random() < 0.75:
                self.mutations.append(f"Line {node.lineno}: Removed upper-bound clamping min()")
                return node.args[1]
        if isinstance(node.func, ast.Name) and node.func.id == "max" and len(node.args) == 2:
            if self.rng.random() < 0.75:
                self.mutations.append(f"Line {node.lineno}: Removed floor guard max(0.0, ...)")
                return node.args[1]
        return node


def synthesize_ticket_with_gemini(base_spec: str, buggy_code: str, api_key: str) -> str:
    if not api_key:
        return f"### Engineering Bug Report\n{base_spec}\n\n### Task\nAudit `buggy_code.py`, fix all boundary and security defects, and return the complete module."
    try:
        from google import genai
        client = genai.Client(api_key=api_key)
        prompt = (
            "Rewrite this specification as a realistic, leak-free GitHub issue ticket for fixing `buggy_code.py`. "
            "Do NOT reveal exact line numbers or solution code.\n\n"
            f"Spec:\n{base_spec}\n\nBuggy Code:\n```python\n{buggy_code}\n```"
        )
        for m in ("gemini-2.5-flash", "gemini-2.0-flash", "gemini-3-flash-preview"):
            try:
                resp = client.models.generate_content(model=m, contents=prompt)
                if resp.text:
                    return resp.text.strip()
            except Exception:
                continue
    except Exception:
        pass
    return f"### Engineering Bug Report\n{base_spec}"


def generate_task_package(module_key: str, seed: int, api_key: str = "") -> dict:
    spec_data = SEED_MODULES[module_key]
    rng = random.Random(seed)
    tree = ast.parse(spec_data["gold_code"])
    transformer = FaultSurgeryTransformer(rng)
    mutated_tree = transformer.visit(copy.deepcopy(tree))
    ast.fix_missing_locations(mutated_tree)
    buggy_code = ast.unparse(mutated_tree) + "\n"

    if buggy_code.strip() == spec_data["gold_code"].strip():
        buggy_code = spec_data["gold_code"].replace(">=", ">", 1).replace("!=", "==", 1)
        transformer.mutations.append("Injected fallback boundary/guard defect")

    gold_diff = "".join(difflib.unified_diff(
        buggy_code.splitlines(keepends=True),
        spec_data["gold_code"].splitlines(keepends=True),
        fromfile="buggy_code.py",
        tofile="gold_code.py",
    ))
    fp = hashlib.sha256(f"{module_key}:{seed}:{buggy_code}".encode()).hexdigest()[:16]
    return {
        "task_id": f"PPF-{module_key.upper()}-{fp}",
        "module_key": module_key,
        "title": spec_data["title"],
        "domain": spec_data["domain"],
        "seed": seed,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "injected_faults": transformer.mutations,
        "problem_spec": synthesize_ticket_with_gemini(spec_data["base_spec"], buggy_code, api_key),
        "buggy_code": buggy_code,
        "gold_code": spec_data["gold_code"],
        "gold_patch": gold_diff,
        "test_suite": spec_data["test_code"],
    }
