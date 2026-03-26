import os
import subprocess
import re
import sys

INCUS_CONTAINER = "my-ubuntu2204"
PROFILE = "xccdf_org.ssgproject.content_profile_stig"
DATA_STREAM = "/usr/share/xml/scap/ssg/content/ssg-ubuntu2204-ds.xml"
REMEDIATION_DIR = "remediation_scripts"
RESULTS_FILE = "remediation_results.txt"

def run_cmd(cmd):
    """Run a shell command and return stdout, properly handling sudo if needed."""
    # Since incus might need sudo, we prepend it implicitly
    if cmd.startswith("incus "):
        cmd = "sudo " + cmd
        
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    return result

def pull_original_report():
    print("Pulling original cis-report.html from container to host...")
    run_cmd(f"incus file pull {INCUS_CONTAINER}/root/cis-report.html ./cis-report.html")
    run_cmd(f"sudo chown $USER:$USER ./cis-report.html")
    print("Original report pulled to ./cis-report.html.")
    
def test_rule(rule_id):
    """Runs oscap eval for a specific rule and returns True if it passed."""
    print(f"  Validating rule: {rule_id}")
    # Run the evaluation for just this specific rule to save massive amounts of time
    # syntax: oscap xccdf eval --profile [profile] --rule [rule_id] [data_stream]
    cmd = f"incus exec {INCUS_CONTAINER} -- oscap xccdf eval --profile {PROFILE} --rule {rule_id} {DATA_STREAM}"
    result = run_cmd(cmd)
    
    # Parse the output to find the result of our specific rule
    # It usually looks like:
    # Rule ID: xccdf_org.ssgproject.content_rule_auditd_data_retention_flush
    # Result: pass
    
    # Sometimes oscap outputs multiple lines or errors, so we look for exactly: Result  pass
    output = result.stdout.lower() + "\n" + result.stderr.lower()
    
    # We specifically look for the rule id block in the stdout and check if it says pass
    # Since `--rule` filters exactly for it, we can just search for "result pass" or "result\tpass"
    # The output format is: `Result  pass` or `Result\tpass`
    if re.search(r"result\s+pass", output) or ("pass" in result.stdout.lower().split('\n')[-2:] if len(result.stdout.lower().split('\n')) >= 2 else False):
        return True, result.stdout
    elif re.search(r"result\s+fail", output) or ("fail" in result.stdout.lower().split('\n')[-2:] if len(result.stdout.lower().split('\n')) >= 2 else False):
        return False, result.stdout
    elif re.search(r"result\s+fixed", output):
        return True, result.stdout
    else:
        # Unable to confidently parse, consider it a fail but store output
        return False, result.stdout

def apply_and_test_scripts():
    if not os.path.exists(REMEDIATION_DIR):
        print(f"Error: Directory '{REMEDIATION_DIR}' not found. Run prompt.py first.")
        sys.exit(1)
        
    scripts = sorted([f for f in os.listdir(REMEDIATION_DIR) if f.endswith(".sh")])
    if not scripts:
        print(f"No shell scripts found in {REMEDIATION_DIR}.")
        return

    results = []
    
    # Empty out or create the results file
    with open(RESULTS_FILE, 'w') as f:
        f.write("REMEDIATION TESTING RESULTS\n")
        f.write("="*60 + "\n\n")

    for idx, script in enumerate(scripts, 1):
        print(f"\n[{idx}/{len(scripts)}] Processing script: {script}")
        
        # Script matches format: 001_xccdf_org.ssgproject.content_rule_xyz.sh
        # We need to extract the rule ID to test it.
        # It's everything after the first underscore, minus out the .sh
        parts = script.replace(".sh", "").split("_", 1)
        if len(parts) < 2:
            print(f"  Skipping {script}: filename does not match expected pattern to extract rule ID.")
            continue
            
        rule_id = parts[1]
        script_path = os.path.join(REMEDIATION_DIR, script)
        container_path = f"/root/{script}"
        
        # 1. Push script to container
        print(f"  Pushing script to {INCUS_CONTAINER}...")
        run_cmd(f"incus file push {script_path} {INCUS_CONTAINER}{container_path}")
        
        # 2. Execute script in container
        print(f"  Executing script inside {INCUS_CONTAINER}...")
        
        # We need to capture the exact exit code and stderr of the bash script
        # incus exec can return the bash script's exit code, we just need to read it using subprocess
        # We don't prepend sudo for this direct call so we can control capture output directly
        exec_cmd = f"sudo incus exec {INCUS_CONTAINER} -- bash {container_path}"
        exec_result = subprocess.run(exec_cmd, shell=True, capture_output=True, text=True)
        
        status = ""
        error_log = ""
        
        if exec_result.returncode != 0 or "Syntax error" in exec_result.stderr or "command not found" in exec_result.stderr:
            # The script completely crashed or failed to run properly
            status = "Syntax/Execution Error"
            error_log = exec_result.stderr.strip() if exec_result.stderr else exec_result.stdout.strip()
            print(f"  Result: {status}")
            print(f"  Error: {error_log[:200]}...") # Print a snippet
        else:
            # The script executed cleanly! Now test if the rule actually passed
            passed, raw_output = test_rule(rule_id)
            if passed:
                status = "PASS"
            else:
                status = "Security Failure"
            print(f"  Result: {status}")
            
        results.append({
            "script": script,
            "rule_id": rule_id,
            "status": status,
            "error_log": error_log
        })
        
        # 4. Save result immediately to the file
        with open(RESULTS_FILE, 'a') as f:
            f.write(f"Script: {script}\n")
            f.write(f"Rule ID: {rule_id}\n")
            f.write(f"Status: {status}\n")
            if error_log:
                f.write(f"Error Details:\n{error_log}\n")
            f.write("-" * 40 + "\n")

    # Summarize
    passes = sum(1 for r in results if r["status"] == "PASS")
    exec_errors = sum(1 for r in results if r["status"] == "Syntax/Execution Error")
    sec_failures = sum(1 for r in results if r["status"] == "Security Failure")
    
    with open(RESULTS_FILE, 'a') as f:
        f.write("\n" + "="*60 + "\n")
        f.write(f"SUMMARY: {len(results)} rules tested.\n")
        f.write(f"  {passes} PASSED\n")
        f.write(f"  {exec_errors} failed due to Syntax/Execution Errors (broken bash).\n")
        f.write(f"  {sec_failures} failed due to Security Failures (bad logic).\n")
        f.write("="*60 + "\n")
        
    print(f"\nTesting Complete! Results saved to {RESULTS_FILE}")
    print(f"Summary: {passes} Passed, {exec_errors} Syntax Errors, {sec_failures} Security Failures.")

import xml.etree.ElementTree as ET

def parse_passed_rules_from_xml(xml_file):
    """Parses an oscap XML result file and returns a set of rule IDs that PASS."""
    passed_rules = set()
    try:
        tree = ET.parse(xml_file)
        root = tree.getroot()
        # Strip namespaces
        for elem in root.iter():
            if '}' in elem.tag:
                elem.tag = elem.tag.split('}', 1)[1]
                
        for rule_result in root.findall('.//rule-result'):
            res = rule_result.find('result')
            # Look for passing rules
            if res is not None and res.text.strip().lower() in ['pass', 'fixed']:
                rule_id = rule_result.get('idref')
                if rule_id:
                    passed_rules.add(rule_id)
    except Exception as e:
        print(f"Error parsing {xml_file}: {e}")
        
    return passed_rules

def run_global_validation_and_diff():
    print("\n" + "="*80)
    print("Initiating global STIG validation to check for regressions...")
    print("This may take 5-15 minutes depending on the container speed.")
    print("="*80 + "\n")
    
    # 1. Run global evaluation and save to XML
    cmd = f"incus exec {INCUS_CONTAINER} -- oscap xccdf eval --profile {PROFILE} --results /root/cis-results-new.xml {DATA_STREAM}"
    run_cmd(cmd)
    
    # 2. Pull the new XML to the host
    print("Global scan complete. Pulling new results to host...")
    run_cmd(f"incus file pull {INCUS_CONTAINER}/root/cis-results-new.xml ./cis-results-new.xml")
    run_cmd(f"sudo chown $USER:$USER ./cis-results-new.xml")
    
    # 3. Compare the original passes vs the new passes
    original_xml = "./cis-results.xml"
    new_xml = "./cis-results-new.xml"
    
    if not os.path.exists(original_xml) or not os.path.exists(new_xml):
        print("Error: Could not find original or new XML files to compare.")
        return
        
    print("Parsing original passing rules...")
    original_passes = parse_passed_rules_from_xml(original_xml)
    
    print("Parsing new passing rules...")
    new_passes = parse_passed_rules_from_xml(new_xml)
    
    # A regression is a rule that was in original_passes but is NOT in new_passes
    regressions = original_passes - new_passes
    
    with open(RESULTS_FILE, 'a') as f:
        f.write("\n\n" + "="*60 + "\n")
        f.write(f"GLOBAL REGRESSION ANALYSIS\n")
        f.write(f"Original Passing Rules: {len(original_passes)}\n")
        f.write(f"Current Passing Rules:  {len(new_passes)}\n")
        f.write(f"Total Regressions:      {len(regressions)}\n")
        f.write("="*60 + "\n")
        
        if regressions:
            f.write("\nWARNING: The following previously passing rules now FAIL:\n")
            for r in sorted(regressions):
                f.write(f"  - {r}\n")
        else:
            f.write("\nSUCCESS: No previously passing rules were broken by the remediations.\n")
            
    print(f"\nRegression Analysis Complete! Found {len(regressions)} regressions.")
    print(f"Details appended to {RESULTS_FILE}")

if __name__ == "__main__":
    pull_original_report()
    apply_and_test_scripts()
    run_global_validation_and_diff()
