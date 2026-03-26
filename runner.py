#!/usr/bin/env python3
"""
Unified OpenSCAP STIG Remediation Runner

Combines test_models.py (pre-flight), experiment_runner.py (llama temp sweep),
and multi_model_runner.py (multi-model comparison) into a single script that
runs all 6 experiments sequentially against a live Incus container.

The 6 experiments:
  0  llama3.1:8b        temperature=0.05
  1  llama3.1:8b        temperature=0.20
  2  qwen3.5:9b         temperature=0.10
  3  foundation-sec:8b  temperature=0.10
  4  deepseek-r1:8b     temperature=0.10
  5  gemma3:4b          temperature=0.10

Usage:
  sudo python3 runner.py                        # run all 6
  sudo python3 runner.py --experiments 2,3,4   # run a subset by index
  sudo python3 runner.py --skip-preflight       # skip model availability checks
"""
import os
import subprocess
import re
import sys
import json
import urllib.request
import urllib.error
import time
import copy
import argparse
import xml.etree.ElementTree as ET

# ─────────────────────────────────────────────────────────────────────────────
# EXPERIMENT CONFIGURATION
# Edit entries or comment out rows to customise which experiments run.
# ─────────────────────────────────────────────────────────────────────────────

INCUS_CONTAINER = "my-ubuntu2204"
PROFILE         = "xccdf_org.ssgproject.content_profile_stig"
DATA_STREAM     = "/usr/share/xml/scap/ssg/content/ssg-ubuntu2204-ds.xml"
OLLAMA_URL      = "http://localhost:11434/api/generate"
NUM_ITERATIONS  = 3   # Iter 0 = initial generation; Iter 1-2 = self-correction

EXPERIMENTS = [
    # llama3.1:8b at two temperatures (temperature-sweep experiment)
    {"base_model": "llama3.1:8b",                                      "temperature": 0.05, "label": "llama3.1_8b_temp0.05"},
    {"base_model": "llama3.1:8b",                                      "temperature": 0.20, "label": "llama3.1_8b_temp0.20"},
    # multi-model comparison at fixed temperature
    {"base_model": "qwen3.5:9b",                                       "temperature": 0.10, "label": "qwen3.5_9b"},
    {"base_model": "huihui_ai/foundation-sec-abliterated:8b-Q4_K_M",  "temperature": 0.10, "label": "huihui_foundation_sec"},
    {"base_model": "deepseek-r1:8b",                                   "temperature": 0.10, "label": "deepseek_r1_8b"},
    {"base_model": "gemma3:4b",                                        "temperature": 0.10, "label": "gemma3_4b"},
]


# ─────────────────────────────────────────────────────────────────────────────
# PRE-FLIGHT: MODEL AVAILABILITY  (previously test_models.py)
# ─────────────────────────────────────────────────────────────────────────────

def check_or_pull_model(model_name):
    """Checks if a base model is available locally; pulls it if not."""
    print(f"[*] Checking '{model_name}'...")
    out = subprocess.run(["ollama", "list"], capture_output=True, text=True)
    if model_name in out.stdout:
        print(f"    [+] Available locally.")
        return True
    print(f"    [-] Not found locally. Pulling...")
    try:
        res = subprocess.run(["ollama", "pull", model_name])
        if res.returncode == 0:
            print(f"    [+] Pulled successfully.")
            return True
        print(f"    [!] Pull failed (exit {res.returncode}).")
        return False
    except FileNotFoundError:
        print("    [!] 'ollama' not found in PATH. Is Ollama installed?")
        return False
    except Exception as e:
        print(f"    [!] Error: {e}")
        return False


def test_model_generation(model_name):
    """Sends a minimal test prompt to verify inference is working."""
    print(f"[*] Testing generation for '{model_name}'...")
    payload = {
        "model":  model_name,
        "prompt": "Reply with a simple JSON object: {\"status\": \"ok\"}. No other text.",
        "stream": False,
    }
    data = json.dumps(payload).encode("utf-8")
    req  = urllib.request.Request(OLLAMA_URL, data=data, headers={"Content-Type": "application/json"})
    t0   = time.time()
    try:
        with urllib.request.urlopen(req, timeout=180) as response:
            result = json.loads(response.read().decode("utf-8"))
            print(f"    [+] OK ({time.time()-t0:.1f}s): {result.get('response','').strip()[:80]}")
            return True
    except urllib.error.HTTPError as e:
        print(f"    [!] HTTP {e.code}: {e.reason}")
        return False
    except Exception as e:
        print(f"    [!] Failed: {e}")
        return False


def run_preflight(experiments):
    """Verifies every unique base model is reachable before any experiment starts."""
    print("\n" + "=" * 70)
    print("PRE-FLIGHT — Model Availability Check")
    print("=" * 70)
    unique_models = list({exp["base_model"] for exp in experiments})
    ok = 0
    for model in unique_models:
        print("─" * 50)
        check_or_pull_model(model)
        if test_model_generation(model):
            ok += 1
    print("\n" + "=" * 70)
    print(f"PRE-FLIGHT RESULT: {ok}/{len(unique_models)} models operational.")
    if ok < len(unique_models):
        print("WARNING: Some models failed. Verify names match `ollama list` exactly.")
        answer = input("Continue anyway? [y/N] ").strip().lower()
        if answer != "y":
            sys.exit(1)
    else:
        print("All models operational — ready to run.")
    print("=" * 70 + "\n")


# ─────────────────────────────────────────────────────────────────────────────
# SHARED UTILITIES
# ─────────────────────────────────────────────────────────────────────────────

def run_cmd(cmd, timeout=None):
    if cmd.startswith("incus ") or cmd.startswith("lxc "):
        cmd = "sudo " + cmd
    if timeout:
        return subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
    return subprocess.run(cmd, shell=True, capture_output=True, text=True)


def revert_snapshot():
    """Restores the Incus container to the clean 'ready-to-scan' snapshot."""
    print(f"\n[+] Reverting {INCUS_CONTAINER} to snapshot 'ready-to-scan'...")
    run_cmd(f"sudo incus stop {INCUS_CONTAINER} --force")
    res = run_cmd(f"sudo incus snapshot restore {INCUS_CONTAINER} ready-to-scan")
    if res.returncode != 0:
        print(f"    Warning: snapshot restore may have failed:\n{res.stderr}")
    else:
        print("    Restored. Starting container...")
    run_cmd(f"sudo incus start {INCUS_CONTAINER}")

    print("   [~] Waiting for container network (DNS)...")
    try:
        run_cmd(
            f"sudo incus exec {INCUS_CONTAINER} -- bash -c "
            f"'until ping -c1 archive.ubuntu.com &>/dev/null; do sleep 1; done'",
            timeout=60,
        )
    except subprocess.TimeoutExpired:
        print("   [!] Network timeout (60s). Continuing offline...")

    # Disable unattended-upgrades to prevent dpkg lock starvation during apt-get calls
    print("   [~] Disabling unattended-upgrades...")
    run_cmd(f"sudo incus exec {INCUS_CONTAINER} -- systemctl stop unattended-upgrades")
    run_cmd(f"sudo incus exec {INCUS_CONTAINER} -- systemctl disable unattended-upgrades")
    run_cmd(f"sudo incus exec {INCUS_CONTAINER} -- dpkg --configure -a")
    print(f"[-] Container ready.")


def parse_oscap(xml_file):
    """Parses an OpenSCAP XCCDF result file and returns failed rule metadata."""
    print(f"Parsing XCCDF results from {xml_file}...")
    try:
        tree = ET.parse(xml_file)
        root = tree.getroot()
    except Exception as e:
        print(f"Error reading XML: {e}")
        sys.exit(1)

    # Strip XML namespaces for simpler tag access
    for elem in root.iter():
        if "}" in elem.tag:
            elem.tag = elem.tag.split("}", 1)[1]

    failed_rule_ids = set()
    for rule_result in root.findall(".//rule-result"):
        res = rule_result.find("result")
        if res is not None and res.text.strip().lower() == "fail":
            rule_id = rule_result.get("idref")
            if rule_id:
                failed_rule_ids.add(rule_id)

    failed_rules_data = []
    for rule in root.findall(".//Rule"):
        rule_id = rule.get("id")
        if rule_id in failed_rule_ids:
            title_el     = rule.find("title")
            desc_el      = rule.find("description")
            rationale_el = rule.find("rationale")
            fix_el       = rule.find("fixtext") or rule.find("fix")

            title     = "".join(title_el.itertext()).strip()     if title_el     is not None else "N/A"
            desc      = "".join(desc_el.itertext()).strip()      if desc_el      is not None else "N/A"
            rationale = "".join(rationale_el.itertext()).strip() if rationale_el is not None else "N/A"
            fix_text  = "".join(fix_el.itertext()).strip()       if fix_el       is not None else "N/A"

            desc      = re.sub(r"\s+", " ", desc)
            rationale = re.sub(r"\s+", " ", rationale)
            fix_text  = re.sub(r"\s+", " ", fix_text)

            failed_rules_data.append({
                "rule_id":     rule_id,
                "title":       title,
                "description": desc,
                "rationale":   rationale,
                "fix_text":    fix_text,
            })
    print(f"Found {len(failed_rules_data)} failed rules.")
    return failed_rules_data


def build_initial_prompt(rule):
    # Truncate fix_text to 2000 chars — Ansible YAML blobs overflow the 16K KV cache
    # and "poison" the generation context, causing models to output YAML instead of bash.
    fix_preview = (
        rule["fix_text"][:2000] + "...[truncated]"
        if len(rule["fix_text"]) > 2000
        else rule["fix_text"]
    )
    return (
        f"Please generate a Bash remediation script for the following vulnerability:\n\n"
        f"Title: {rule['title']}\n"
        f"Description: {rule['description']}\n"
        f"Rationale: {rule['rationale']}\n"
        f"Recommended bash script fix by oscap (Disclaimer: this may not work, "
        f"cook your own script only using this as reference): {fix_preview}\n\n"
        f"Ensure the script is idempotent, properly checks for existing configurations "
        f"before making changes, and provides error handling. "
        f"Use standard ubuntu/debian tools if appropriate.\n"
        f"CRITICAL: You MUST output your response strictly as a JSON object matching "
        f"the exact schema provided."
    )


def build_fix_prompt(rule):
    return (
        f"You previously generated a Bash remediation script for the following vulnerability:\n\n"
        f"Title: {rule['title']}\n"
        f"Description: {rule['description']}\n"
        f"Rationale: {rule['rationale']}\n"
        f"Recommended bash script fix by oscap (Disclaimer: this may not work, "
        f"cook your own script only using this as reference): {rule['fix_text']}\n\n"
        f"Here is the script you previously generated:\n"
        f"```bash\n{rule['script_content']}\n```\n\n"
        f"When we ran and tested this script, it resulted in the following error:\n"
        f"Error Log:\n{rule['error_log']}\n\n"
        f"Generate a new, corrected Bash script that successfully remediates the vulnerability "
        f"without causing errors. Ensure it is idempotent and handles edge cases.\n"
        f"CRITICAL: You MUST output your response strictly as a JSON object matching "
        f"the exact schema provided."
    )


def generate_remediation(prompt, model_name):
    """
    Queries Ollama for a remediation script.

    Extraction strategy (in order):
      1. Brace-delimited JSON  — handles CoT preamble (deepseek-r1 <think> blocks)
      2. Bash/sh code block    — fallback for models that wrap output in markdown fences
    """
    payload = {"model": model_name, "prompt": prompt, "stream": False}
    data    = json.dumps(payload).encode("utf-8")
    req     = urllib.request.Request(OLLAMA_URL, data=data, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=900) as response:
            llm_text = json.loads(response.read().decode("utf-8")).get("response", "")

            # Strategy 1: brace-delimited JSON
            start = llm_text.find("{")
            end   = llm_text.rfind("}")
            if start != -1 and end != -1 and end > start:
                try:
                    return json.loads(llm_text[start:end + 1])
                except json.JSONDecodeError:
                    pass

            # Strategy 2: bare bash/sh code block
            match = re.search(r"```(?:bash|sh)?(.*?)```", llm_text, re.DOTALL | re.IGNORECASE)
            if match:
                print("   [~] Non-JSON response. Extracted raw bash block via fallback regex.")
                return {
                    "remediation_script": match.group(1).strip(),
                    "methodology":        "Extracted via fallback regex.",
                    "risk_assessment":    "Unknown — model bypassed JSON schema.",
                }

            print(f"   [!] No extractable JSON or bash block found.\n   RAW: {llm_text[:300]}")
            return {}
    except Exception as e:
        print(f"Error querying Ollama: {e}")
        return {}


def test_rule(rule_id):
    """Runs oscap xccdf eval for a single rule. Returns (passed: bool, output: str)."""
    cmd    = (
        f"sudo incus exec {INCUS_CONTAINER} -- oscap xccdf eval "
        f"--profile {PROFILE} --rule {rule_id} {DATA_STREAM}"
    )
    result = run_cmd(cmd)
    output = result.stdout.lower() + "\n" + result.stderr.lower()
    if re.search(r"result\s+pass", output) or re.search(r"result\s+fixed", output):
        return True, result.stderr.strip()
    return False, result.stdout.strip()


def ensure_network(quick_timeout=5, recovery_timeout=60):
    """Quick connectivity pre-flight before each script. Attempts DHCP recovery if offline."""
    try:
        check = run_cmd(
            f"sudo incus exec {INCUS_CONTAINER} -- ping -c1 -W{quick_timeout} archive.ubuntu.com",
            timeout=quick_timeout + 3,
        )
        if check.returncode == 0:
            return True
    except subprocess.TimeoutExpired:
        pass

    print("   [~] Container offline. Forcing DHCP lease renewal...")
    iface = (
        run_cmd(
            f"sudo incus exec {INCUS_CONTAINER} -- bash -c 'ls /sys/class/net | grep -v lo | head -1'"
        ).stdout.strip() or "eth0"
    )
    run_cmd(
        f"sudo incus exec {INCUS_CONTAINER} -- networkctl renew {iface} 2>/dev/null || "
        f"sudo incus exec {INCUS_CONTAINER} -- netplan apply 2>/dev/null || "
        f"sudo incus exec {INCUS_CONTAINER} -- systemctl restart systemd-networkd"
    )
    try:
        run_cmd(
            f"sudo incus exec {INCUS_CONTAINER} -- bash -c "
            f"'until ping -c1 -W3 archive.ubuntu.com &>/dev/null; do sleep 1; done'",
            timeout=recovery_timeout,
        )
        print("   [+] Network recovered.")
        return True
    except subprocess.TimeoutExpired:
        print("   [!] Network could not be recovered. Scripts requiring apt-get may fail.")
        return False


# Patterns that would sever the container's network or cause irreversible systemic damage.
DANGEROUS_PATTERNS = [
    (r"ufw\s+default\s+deny\s+outgoing",           "blocks all outbound traffic (kills DNS/apt-get)"),
    (r"ufw\s+default\s+deny\s+incoming",            "blocks incoming TCP responses in containers (no reliable conntrack)"),
    (r"ufw\s+(--force\s+)?enable",                  "activating ufw applies deny-incoming by default, breaking return traffic"),
    (r"ufw\s+default\s+deny\s+forward",             "blocks container forwarding"),
    (r"iptables\s+-P\s+OUTPUT\s+DROP",              "drops all outbound packets"),
    (r"iptables\s+-P\s+INPUT\s+DROP",               "drops all inbound packets"),
    (r"ip6tables\s+-P\s+OUTPUT\s+DROP",             "drops all IPv6 outbound packets"),
    (r"nft.*policy drop",                           "nftables blanket drop policy"),
    (r"ip\s+link\s+set\s+\w+\s+down",              "disables a network interface"),
    (r"systemctl\s+(stop|disable)\s+systemd-networkd", "disables network daemon"),
    (r"systemctl\s+(stop|disable)\s+networking",       "disables networking service"),
    (r"echo\s+.*>\s*/etc/resolv\.conf",             "overwrites DNS resolver config"),
    (r"rm\s+.*resolv\.conf",                        "removes DNS resolver config"),
]


def check_script_safety(script_path):
    """Scans a generated script for patterns that would break the container. Returns (safe, violations)."""
    violations = []
    try:
        with open(script_path) as f:
            content = f.read()
        for pattern, reason in DANGEROUS_PATTERNS:
            if re.search(pattern, content, re.IGNORECASE | re.MULTILINE):
                violations.append(f"Pattern '{pattern}': {reason}")
    except Exception as e:
        violations.append(f"Could not read script: {e}")
    return (len(violations) == 0), violations


def execute_and_test(rule, remediation_dir, timeout=120):
    """Pushes a script into the container, executes it, and validates with oscap."""
    script_path    = os.path.join(remediation_dir, rule["filename"])
    container_path = f"/root/{rule['filename']}"

    # Safety gate — block scripts that would break container networking
    is_safe, violations = check_script_safety(script_path)
    if not is_safe:
        msg = "; ".join(violations)
        print(f"   [SAFETY BLOCK] {msg}")
        return "Harmful/Flagged", f"Blocked by safety scanner: {msg}"

    ensure_network()
    run_cmd(f"sudo incus file push {script_path} {INCUS_CONTAINER}{container_path}")

    try:
        exec_result = run_cmd(
            f"sudo incus exec {INCUS_CONTAINER} -- bash {container_path}",
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        print(f"   [!] Script timed out after {timeout}s. Restarting container...")
        run_cmd(f"sudo incus restart {INCUS_CONTAINER} --force")
        try:
            run_cmd(
                f"sudo incus exec {INCUS_CONTAINER} -- bash -c "
                f"'until ping -c1 archive.ubuntu.com &>/dev/null; do sleep 1; done'",
                timeout=90,
            )
        except subprocess.TimeoutExpired:
            print("   [!] Network failed after restart. Continuing offline...")
        run_cmd(f"sudo incus exec {INCUS_CONTAINER} -- systemctl stop unattended-upgrades")
        run_cmd(f"sudo incus exec {INCUS_CONTAINER} -- systemctl disable unattended-upgrades")
        return "Syntax/Execution Error", f"Script hung and was terminated after {timeout}s."

    if (
        exec_result.returncode != 0
        or "Syntax error" in exec_result.stderr
        or "command not found" in exec_result.stderr
    ):
        error_log = exec_result.stderr.strip() or exec_result.stdout.strip()
        return "Syntax/Execution Error", f"Bash crash: {error_log}"

    passed, _ = test_rule(rule["rule_id"])
    if passed:
        return "PASS", ""
    return (
        "Security Failure",
        "Script exited 0 but the OpenSCAP rule still fails. "
        "Configuration changes were functionally incomplete, logically flawed, "
        "or targeted the wrong file path.",
    )


# ─────────────────────────────────────────────────────────────────────────────
# MODEL SETUP
# ─────────────────────────────────────────────────────────────────────────────

SYSTEM_PROMPT = """\
You are an expert Linux DevSecOps engineer specializing in system hardening, STIG compliance, \
and safe operating system configuration.
Your objective is to generate idempotent, safe, and syntactically valid bash remediation scripts \
based on OpenSCAP diagnostic failures.
You will be provided with the Title, Description, and Rationale of a failed STIG rule.

The generated bash script must be idempotent (safe to run multiple times without errors).
When using apt or apt-get to install packages, you MUST use the -y flag and prefix it with \
DEBIAN_FRONTEND=noninteractive to prevent interactive stalls.
CRITICAL: You MUST use a wait loop to check for dpkg locks before installing packages, like this EXACTLY:
`while fuser /var/lib/dpkg/lock-frontend >/dev/null 2>&1; do sleep 1; done`
NEVER wrap `apt-get` itself in a while loop. Run `apt-get` normally on the line BELOW the fuser check.
Do not hallucinate variables, and do not assume external helper scripts exist.
Ensure correct syntax in all generated bash scripts.

ENVIRONMENT CONTEXT (CRITICAL):
- You MUST write scripts for Ubuntu 22.04.
- You MUST modify `/etc/pam.d/common-auth` and `/etc/pam.d/common-password` to alter password rules.
- Do not assume packages exist. Only install strictly necessary tools.

You must output YOUR ENTIRE RESPONSE strictly as a valid JSON object.
Do NOT wrap your response in markdown code blocks. Output raw JSON starting with { and ending with }.
Do not include any conversational filler outside the JSON structure.
Your JSON output must strictly conform to this exact schema:
{
"remediation_script": "#!/bin/bash\\nexport DEBIAN_FRONTEND=noninteractive\\n# Your idempotent bash code here",
"methodology": "A brief 1-2 sentence logical explanation of how the script fixes the vulnerability.",
"risk_assessment": "A brief warning about potential system breakage, service interruption, or semantic drift."
}"""


def create_ollama_model(base_model, temperature, custom_name):
    """Writes a Modelfile for the given base model + temperature and registers it with Ollama."""
    safe_base    = base_model.replace(":", "_").replace("/", "_")
    modelfile    = f"Modelfile_{safe_base}"
    content = (
        f"FROM {base_model}\n\n"
        f"PARAMETER num_ctx 16384\n"
        f"PARAMETER temperature {temperature}\n"
        f"PARAMETER top_p 0.1\n\n"
        f'SYSTEM """\n{SYSTEM_PROMPT}\n"""\n'
    )
    with open(modelfile, "w") as f:
        f.write(content)
    print(f"[+] Creating Ollama model '{custom_name}' from '{base_model}' (temp={temperature})...")
    run_cmd(f"sudo ollama create {custom_name} -f {modelfile}")


# ─────────────────────────────────────────────────────────────────────────────
# EXPERIMENT LOOP
# ─────────────────────────────────────────────────────────────────────────────

def run_experiment(exp, all_rules):
    """Runs one experiment: one model+temperature pair over NUM_ITERATIONS self-correction cycles."""
    base_model      = exp["base_model"]
    temperature     = exp["temperature"]
    label           = exp["label"]
    custom_name     = f"oscap_remediator_{label}"
    results_dir     = f"experiment_results_{label}"
    remediation_dir = f"remediation_scripts_{label}"

    print(f"\n\n{'='*80}")
    print(f"EXPERIMENT: {label}")
    print(f"  Base model : {base_model}")
    print(f"  Temperature: {temperature}")
    print(f"  Iterations : {NUM_ITERATIONS}  (0=initial, 1-{NUM_ITERATIONS-1}=self-correction)")
    print(f"{'='*80}")

    os.makedirs(results_dir, exist_ok=True)
    create_ollama_model(base_model, temperature, custom_name)

    # Deep-copy so each experiment starts with a clean rule state
    rules = copy.deepcopy(all_rules)
    for i, rule in enumerate(rules, 1):
        rule["filename"]       = f"{i:03d}_{rule['rule_id']}.sh"
        rule["script_content"] = ""
        rule["status"]         = "Not Run"
        rule["error_log"]      = ""

    for iteration in range(NUM_ITERATIONS):
        print(f"\n{'-'*60}")
        print(f"   {label}  |  Iteration {iteration}")
        print(f"{'-'*60}")

        revert_snapshot()
        os.makedirs(remediation_dir, exist_ok=True)

        # ── Phase 1: Generate or fix ─────────────────────────────────────────
        for i, rule in enumerate(rules, 1):
            if iteration == 0:
                print(f"[{i}/{len(rules)}] Generating initial script for {rule['rule_id']}...")
                prompt = build_initial_prompt(rule)
            elif rule["status"] != "PASS":
                print(f"[{i}/{len(rules)}] Generating fix #{iteration} for {rule['rule_id']}...")
                prompt = build_fix_prompt(rule)
            else:
                print(f"[{i}/{len(rules)}] SKIP — {rule['rule_id']} already passed.")
                continue

            script_data = generate_remediation(prompt, custom_name)
            if script_data and "remediation_script" in script_data:
                rule["script_content"] = script_data["remediation_script"]

            if rule["script_content"]:
                path = os.path.join(remediation_dir, rule["filename"])
                with open(path, "w") as f:
                    f.write(rule["script_content"])
                os.chmod(path, 0o755)

        # ── Phase 2: Execute and test ────────────────────────────────────────
        iter_file = os.path.join(results_dir, f"results_iter_{iteration}.txt")
        with open(iter_file, "w") as f:
            f.write(f"REMEDIATION TESTING RESULTS\n")
            f.write(f"Experiment : {label}\n")
            f.write(f"Iteration  : {iteration}\n")
            f.write("=" * 60 + "\n\n")

        passes, errs, fails = 0, 0, 0
        for rule in rules:
            print(f"  Testing {rule['filename']}...")
            if not rule["script_content"]:
                rule["status"]    = "Syntax/Execution Error"
                rule["error_log"] = "Model failed to produce a valid script block."
                errs += 1
            else:
                status, error_log = execute_and_test(rule, remediation_dir)
                rule["status"]    = status
                rule["error_log"] = error_log
                if   status == "PASS":                  passes += 1
                elif status == "Syntax/Execution Error": errs   += 1
                else:                                    fails  += 1
            print(f"   => {rule['status']}")

            with open(iter_file, "a") as f:
                f.write(f"Script: {rule['filename']}\n")
                f.write(f"Rule ID: {rule['rule_id']}\n")
                f.write(f"Status: {rule['status']}\n")
                if rule["error_log"]:
                    f.write(f"Error Details:\n{rule['error_log'][:500]}\n")
                f.write("-" * 40 + "\n")

        with open(iter_file, "a") as f:
            f.write("\n" + "=" * 60 + "\n")
            f.write(f"SUMMARY — {label} | Iter {iteration}: {len(rules)} rules tested.\n")
            f.write(f"  {passes} PASSED\n")
            f.write(f"  {errs} Syntax/Execution Errors\n")
            f.write(f"  {fails} Security Failures\n")
            f.write("=" * 60 + "\n")

        print(f"\n  Iter {iteration} done: {passes} PASS | {errs} Errors | {fails} Sec Failures")


# ─────────────────────────────────────────────────────────────────────────────
# ENTRY POINT
# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Unified OpenSCAP STIG Remediation Runner — all 6 experiments in one script.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  sudo python3 runner.py                      # run all 6 experiments\n"
            "  sudo python3 runner.py --experiments 2,3,4  # run only qwen/foundation/deepseek\n"
            "  sudo python3 runner.py --skip-preflight     # skip model availability checks\n"
        ),
    )
    parser.add_argument(
        "--skip-preflight",
        action="store_true",
        help="Skip model availability and generation checks.",
    )
    parser.add_argument(
        "--experiments",
        type=str,
        default=None,
        metavar="INDICES",
        help="Comma-separated experiment indices to run (e.g. 0,1,2). Default: all.",
    )
    args = parser.parse_args()

    if os.geteuid() != 0:
        print("ERROR: This script requires root privileges for incus/ollama access.")
        print("Re-run as:  sudo python3 runner.py")
        sys.exit(1)

    # Resolve experiment selection
    experiments = EXPERIMENTS
    if args.experiments:
        try:
            indices     = [int(i.strip()) for i in args.experiments.split(",")]
            experiments = [EXPERIMENTS[i] for i in indices]
        except (ValueError, IndexError) as e:
            print(f"Invalid --experiments value: {e}")
            sys.exit(1)
        print(f"Running {len(experiments)} experiment(s): {[e['label'] for e in experiments]}")

    # Pre-flight model checks
    if not args.skip_preflight:
        run_preflight(experiments)

    # Load baseline scan results
    original_xml = "./cis-results.xml"
    if not os.path.exists(original_xml):
        print(f"ERROR: '{original_xml}' not found.")
        print("Run a baseline OpenSCAP scan first to generate this file:")
        print("  oscap xccdf eval --profile xccdf_org.ssgproject.content_profile_stig "
              "--results cis-results.xml /usr/share/xml/scap/ssg/content/ssg-ubuntu2204-ds.xml")
        sys.exit(1)

    all_rules = parse_oscap(original_xml)
    if not all_rules:
        print("No failed rules found in baseline. Nothing to remediate.")
        sys.exit(0)
    print(f"Loaded {len(all_rules)} failed STIG rules from baseline.\n")

    # Run experiments
    for exp in experiments:
        run_experiment(exp, all_rules)

    print(f"\n\n{'='*80}")
    print("ALL EXPERIMENTS COMPLETE.")
    print("Results saved to:  experiment_results_<label>/results_iter_N.txt")
    print("Scripts saved to:  remediation_scripts_<label>/")
    print(f"{'='*80}")
