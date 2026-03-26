# Comprehensive Analysis: Automated STIG Remediation using Open-Weight LLMs

## 1. Overview and Methodology
This report synthesizes the experimental results from running an automated OpenSCAP DevSecOps pipeline (`experiment_runner.py` and `multi_model_runner.py`) across five different LLMs targeting 64 failed Ubuntu 22.04 STIG rules inside an Incus container.

Each generated bash script aimed to remediate a specific failure. The target execution environment required idempotent bash scripts. Each model was evaluated over three iterations (Iter 0: initial attempt; Iter 1 & 2: self-correction based on `stdout`/`stderr` logs of the previous failure).

### Prompt Engineering and Accuracy Improvements
Several specific adjustments had to be coded into the python runner to handle LLM edge cases and improve script accuracy:
1. **Truncating OpenSCAP Fix Text (`fix_text_preview`):** OpenSCAP's recommended XML `fixtext` often contains immense Ansible YAML blobs. When passed to the LLMs, these blobs overflowed the 16K KV cache causing CPU fallback, and "poisoned" the context, causing the LLMs to reply with Ansible YAML instead of bash. Truncating to 2000 characters stabilized inference.
2. **Handling DPkg Deadlocks:** A critical prompt engineering addition explicitly dictated the use of a while-loop `fuser /var/lib/dpkg/lock-frontend` before `apt-get` calls, and `DEBIAN_FRONTEND=noninteractive`. Otherwise, early LLM failures caused apt to hang, leaving stale lock files that poisoned all subsequent remediations.
3. **Rigid Schema Output:** The system prompt forced a strict JSON schema output (`remediation_script`, `methodology`, `risk_assessment`) so the pipeline could automatically extract the exact bash commands without markdown wrapping formatting issues. A fallback regex extractor was later added to `multi_model_runner.py` to catch models that appended markdown tags (` ```bash `) anyway.
4. **Iterative Self-Correction Loop:** The script architecture fed the specific structural bash failures (`Syntax/Execution Error`) or `oscap` re-evaluation state (`Security Failure`) back to the LLMs. Providing the actual container traceback log significantly improved Iteration 1 performance for models capable of reasoning.

---

## 2. Model Performance Summary (Best Iterations Selected)

| Model | Best Iter | PASS | Syntax/Exec Errors | Security Failures |
|---|---|---|---|---|
| **qwen3.5:9b** | **Iter 1** | **44 (68.8%)** | 2 | 18 |
| **deepseek-r1:8b** | Iter 2 | 33 (51.5%) | 15 | 16 |
| **llama3.1:8b** | Iter 1/2* | 30 (46.8%) | 14 | 20 |
| **gemma3:4b** | Iter 1/2 | 12 (18.7%) | 34 | 18 |
| **huihui_ai/foundation-sec** | Iter 1/2 | 5 (7.8%) | 28 | 31 |

*\*note: tested at temperatures 0.05 and 0.2 previously, yielding identical macro outcomes.*

### Strengths and Weaknesses of Tested Models

#### 🏆 **qwen3.5:9b** (The Clear Winner)
* **Strengths:** Excellent at producing valid Ubuntu/Debian bash, virtually never hallucinates RHEL tools like `authselect` or `dnf`. It had strong JSON schema compliance and showcased the best Iter 0 to Iter 1 self-correction (+16 additional passes based purely on learning from error logs).
* **Weaknesses:** Susceptible to "semantic drift." In Iteration 2, it actually dropped from 44 to 41 passes. When fed highly complex error logs, it tended to overcorrect and break scripts that were previously "almost" working.

#### **deepseek-r1:8b**
* **Strengths:** Solid logical reasoning, correctly identifying complex fixes.
* **Weaknesses:** Its distinct Chain of Thought (`<think>`) generation style frequently broke the strict JSON object parser, causing syntax extraction errors. It reached 33 passes but suffered high execution error rates (15) solely because of its formatting bleeding into the bash block.

#### **gemma3:4b**
* **Strengths:** Lightweight footprint.
* **Weaknesses:** Severely lacks instruction following for strict output JSON schemas. It generated conversational text natively, causing 34 Syntax errors (e.g., actual bash errors reading `json: command not found`). Too small to handle complex Linux sysadmin logic safely.

#### 💀 **huihui_ai/foundation-sec-abliterated:8b-Q4_K_M**
* **Strengths:** Inherently understands STIG rules... theoretically.
* **Weaknesses:** Complete catastrophic failure in this context. It hallucinated RHEL utilities on an Ubuntu machine (e.g. attempting to start `sshd.service` instead of `ssh.service`, configuring `/etc/chrony/chrony.conf` instead of `/etc/chrony.conf`). It wrote Ansible YAML tasks directly into bash files (Syntax Error on `lineinfile:`).

---

## 3. Analysis of Test Cases & Failure Patterns

### The "Uncrackable" Rules
Across the board, even the most performant models (Qwen and DeepSeek) fundamentally failed on a specific subset of test cases:
* **002 `aide_build_database` & 003 `aide_check_audit_tools`:** Container constraints block complete system file scanning, and configuring AIDE via bash usually requires replacing specific config segments correctly. The exact paths in Ubuntu diverge from upstream generic STIG advice, causing models to write configs that oscap rejects.
* **006 `is_fips_mode_enabled`:** Enabling FIPS via `sysctl crypto.fips_enabled=1` fails because the kernel doesn't natively support toggling FIPS in standard Ubuntu containers without specific `ubuntu-advantage` tools. The LLMs don't know this and continuously write the sysctl config.
* **013 to 018: PAM Faillock Configurations:** Linux PAM configurations in Ubuntu require editing `/etc/pam.d/common-auth` and `common-account`. To do it idempotently, `sed` and `awk` must insert lines at specific structural points (e.g., before `pam_deny.so`). All models struggled to write a `sed` statement complex enough to correctly parse and inject multi-line PAM structures without destroying the file.
* **046 `apparmor_configured`:** AppArmor often fails to enable symmetrically inside a nested Incus/LXC container due to kernel isolation. Models correctly issue `systemctl enable apparmor`, which crashes the bash script, classifying it as a syntax/execution failure.

### Types of Failed Test Cases
1. **JSON Extractor Failures:** The LLM hallucinates markdown blocks or conversational text, so the bash execution attempts to run the word "Here is your script", resulting in `command not found`.
2. **Cross-Distro Hallucinations:** Using `authselect` to configure PAM. Ubuntu dropped native support for `authselect` in favor of `pam-auth-update`, but the LLMs generalized security advice towards RHEL.
3. **Partial Configuration Updates (Logical Flaws):** A script executes correctly in bash (Exit Code 0), but only patches 1 out of 2 required files (e.g., updating `/etc/login.defs` but failing to update the PAM layer for password rules). Result: Security Failure.

---

## 4. Fascinating Inferences and Findings

**1. The "Ansible Poisoning" Context Effect:** 
Providing the LLM with the OpenSCAP recommended `fixtext` was intended to help, but because OpenSCAP's database is filled with Ansible tasks, reading that XML poisoned the LLM's generation vector. Models like the fine-tuned `foundation-sec` latched onto the Ansible syntax and lost the capability to write bash. It proves that within an LLM's context window, explicit pattern matching (Ansible) easily overrides generic system instructions ("write a bash script").

**2. The Domain-Specific Fine-Tuning Paradox:**
The model explicitly fine-tuned for cybersecurity (`foundation-sec`) performed the absolute worst. Why? Because the vast majority of STIG automation in enterprise training data focuses on RedHat/CentOS and Ansible. By fine-tuning on "security data", the model's weights became completely disconnected from generalized Ubuntu Bash execution. `qwen3.5:9b`, a generalist model, dominated because it remained flexible enough to obey the OS constraint (`Ubuntu 22.04`).

**3. Negative Returns on Extended Iterations (Semantic Drift):**
We observed that self-correction peaks predictably at Iteration 1. By feeding `stderr` logs to the models, they fix basic typos and syntax faults quickly. However, moving to Iteration 2 often resulted in dropped pass rates (Qwen 44 -> 41). The models entered a state of "semantic drift", where the bloated context of complex OpenSCAP error messages caused them to aggressively restructure their scripts and break previously functional logic rather than surgically fix the remaining issue.

---

## 5. Potential Vectors for Future Improvement

* **File-Context Preloading:** Instead of relying on zero-shot `sed` replacements for complex files (like `/etc/pam.d`), the pipeline should implement reading the target server's config file via Python first, injecting the content into the LLM prompt, and having the LLM rewrite the entirety of the file.
* **Agentic Execution Loop vs. One-Shot Scripting:** To solve complicated rules, the system should pivot from asking the LLM to generate an entire script beforehand, to allowing the LLM an iterative REPL connection to the server. Giving the LLM native access to `cat` then `sed` sequentially would emulate a human operator and bypass "blind" scripting errors.
* **Strict Constrained Decoding:** Enforcing JSON schema constraints dynamically at the Ollama API layer (using structured generation libraries) would entirely eliminate the 30%+ failure rate inflicted upon `gemma` and `deepseek` by JSON formatting errors.
