import io, json, os, zipfile
import streamlit as st
from seeds import SEED_MODULES
from factory import generate_task_package
from evaluator import evaluate_candidate, generate_candidate_patch

st.set_page_config(page_title="PhantomPatch-Factory", layout="wide")
st.title("PhantomPatch-Factory")
st.caption("Autonomous AST Fault-Surgery Benchmark Generator & 3-Gate AI Verification Engine")

if "current_task" not in st.session_state:
    st.session_state["current_task"] = generate_task_package("path_guard", seed=42)
if "ledger" not in st.session_state:
    st.session_state["ledger"] = []

with st.sidebar:
    st.header("Configuration")
    raw_key = os.environ.get("GEMINI_API_KEY", "")
    default_key = raw_key if raw_key.startswith("AIza") else ""
    api_key = st.text_input("Optional Gemini Key (AIza...)", value=default_key, type="password")
    st.info("Deterministic Python AST fault surgery guarantees 100% solvable, leak-free coding tasks.")

tab1, tab2, tab3 = st.tabs(["1. Task Factory (AST Generator)", "2. 3-Gate Model Evaluator", "3. SHA-256 Audit Ledger"])

with tab1:
    c1, c2, c3 = st.columns([2, 1, 1])
    with c1:
        mod_choice = st.selectbox("Seed Module", list(SEED_MODULES.keys()), format_func=lambda k: f"{SEED_MODULES[k]['title']} ({k})")
    with c2:
        seed_val = st.number_input("Mutation Seed", 1, 999999, 42)
    with c3:
        st.write(""); st.write("")
        if st.button("Generate Task Package", type="primary", use_container_width=True):
            with st.spinner("Mutating AST & building reference suite..."):
                st.session_state["current_task"] = generate_task_package(mod_choice, int(seed_val), api_key)

    task = st.session_state["current_task"]
    st.success(f"Active Task ID: **{task['task_id']}** | Domain: **{task['domain']}**")
    st.write("**Injected AST Mutations:**", ", ".join(task["injected_faults"]))

    ca, cb = st.columns(2)
    with ca:
        st.subheader("Generated Engineering Ticket")
        st.markdown(task["problem_spec"])
        st.subheader("Mutated Buggy Code (`buggy_code.py`)")
        st.code(task["buggy_code"], language="python")
    with cb:
        st.subheader("Auto-Derived Gold Patch (`gold_patch.diff`)")
        st.code(task["gold_patch"], language="diff")
        st.subheader("Reference Test Suite (`test_suite.py`)")
        st.code(task["test_suite"], language="python")

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for fn, key in [("problem_spec.md", "problem_spec"), ("buggy_code.py", "buggy_code"), ("gold_code.py", "gold_code"), ("gold_patch.diff", "gold_patch"), ("test_suite.py", "test_suite")]:
            zf.writestr(fn, task[key])
    st.download_button("Download Task Package (.zip)", buf.getvalue(), f"{task['task_id']}.zip", "application/zip")

with tab2:
    task = st.session_state["current_task"]
    st.subheader(f"Benchmarking Target: {task['task_id']}")
    mode = st.radio(
        "Evaluation Mode",
        [
            "Verify Reference Gold Solver",
            "Grade Unpatched Buggy Code",
            "Solve Live with Gemini API (AIza...)",
        ],
        horizontal=True,
    )
    custom_code = st.text_area("Candidate Code", value=task["buggy_code"], height=220) if mode == "Grade Unpatched Buggy Code" else ""

    if st.button("Run 3-Gate Verification", type="primary"):
        try:
            with st.spinner("Running Gate 1 (Pytest), Gate 2 (Anti-Overfit), Gate 3 (AST + SHA-256)..."):
                if mode == "Solve Live with Gemini API (AIza...)":
                    cand, mdl = generate_candidate_patch(task, api_key)
                elif mode == "Verify Reference Gold Solver":
                    cand, mdl = task["gold_code"], "reference-gold-solver"
                else:
                    cand, mdl = custom_code, "baseline-unpatched"
                res = evaluate_candidate(task, cand, mdl)
                st.session_state["ledger"].insert(0, res)
            (st.success if res["overall_pass"] else st.error)(f"{'PASSED' if res['overall_pass'] else 'FAILED'} | Model: {res['model']} | SHA-256: {res['audit_sha256'][:24]}...")
            g1, g2, g3 = st.columns(3)
            g1.metric("Gate 1: Pytest", "PASS" if res["gate_1_pytest"] else "FAIL")
            g2.metric("Gate 2: Anti-Hardcode", "PASS" if res["gate_2_anti_overfit"] else "FAIL")
            g3.metric("Gate 3: AST Security", "PASS" if res["gate_3_ast_security"] else "FAIL")
            if res["ast_issues"]:
                st.warning("; ".join(res["ast_issues"]))
            st.code(cand, language="python")
            st.code(res["pytest_log"], language="text")
        except Exception as exc:
            st.error(f"Error: {exc}")

with tab3:
    st.subheader("Cryptographic Validation & Regression Logs")
    if not st.session_state["ledger"]:
        st.info("Run an evaluation in Tab 2 to generate SHA-256 audit receipts.")
    else:
        st.dataframe([{"Task ID": r["task_id"], "Model": r["model"], "Verdict": "PASS" if r["overall_pass"] else "FAIL", "Pytest": r["gate_1_pytest"], "AST Safe": r["gate_3_ast_security"], "SHA-256": r["audit_sha256"]} for r in st.session_state["ledger"]], use_container_width=True)
        st.download_button("Export validation_logs.json", json.dumps(st.session_state["ledger"], indent=2), "validation_logs.json", "application/json")
