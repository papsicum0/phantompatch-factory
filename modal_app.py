import os, shlex, subprocess
from pathlib import Path
import modal

ROOT = Path(__file__).parent
image = (
    modal.Image.debian_slim(python_version="3.11")
    .pip_install("streamlit", "google-genai", "pytest")
    .add_local_file(ROOT / "seeds.py", "/root/seeds.py")
    .add_local_file(ROOT / "factory.py", "/root/factory.py")
    .add_local_file(ROOT / "evaluator.py", "/root/evaluator.py")
    .add_local_file(ROOT / "app.py", "/root/app.py")
)

app = modal.App(name="phantompatch-factory", image=image)
runtime_secret = modal.Secret.from_dict({"GEMINI_API_KEY": os.environ.get("GEMINI_API_KEY", "")})


@app.function(secrets=[runtime_secret], timeout=120)
def cloud_sandbox_eval(module_key: str, seed: int) -> dict:
    from factory import generate_task_package
    from evaluator import generate_candidate_patch, evaluate_candidate
    api_key = os.environ.get("GEMINI_API_KEY", "")
    task = generate_task_package(module_key, seed, api_key)
    cand, mdl = generate_candidate_patch(task, api_key)
    return evaluate_candidate(task, cand, mdl)


@app.function(secrets=[runtime_secret])
@modal.concurrent(max_inputs=100)
@modal.web_server(8000)
def web():
    target = shlex.quote("/root/app.py")
    subprocess.Popen(f"streamlit run {target} --server.port 8000 --server.address 0.0.0.0 --server.enableCORS=false --server.enableXsrfProtection=false", shell=True)
