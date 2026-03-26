import json
import urllib.request
import urllib.error
import sys
import os

# Configuration
OLLAMA_URL = "http://localhost:11434/api/generate"
MODEL_NAME = "oscap_remediator" # Use the model created from your Modelfile
INPUT_FILE = "oscap_prompts.txt"
OUTPUT_DIR = "remediation_scripts"

def parse_prompts(filename):
    """Parses oscap_prompts.txt and returns a list of prompts."""
    try:
        with open(filename, 'r') as f:
            content = f.read()
    except FileNotFoundError:
        print(f"Error: Could not find {filename}.")
        print("Please run parse_oscap_results.py first to generate this file.")
        sys.exit(1)

    # Split the file by the distinct LLM PROMPT delimiters added by parse_oscap_results.py
    parts = content.split("-" * 40 + " LLM PROMPT " + "-" * 40 + "\n")
    
    prompts = []
    # parts[0] is the text before the first prompt, so we skip it
    for part in parts[1:]:
        # Split by the end delimiter to isolate the prompt text
        prompt_text = part.split("-" * 92 + "\n")[0].strip()
        if prompt_text:
            prompts.append(prompt_text)
            
    return prompts

def generate_remediation(prompt, index):
    """Sends a single prompt to the Ollama API and parses the JSON response."""
    payload = {
        "model": MODEL_NAME,
        "prompt": prompt,
        "stream": False
    }

    data = json.dumps(payload).encode('utf-8')
    req = urllib.request.Request(OLLAMA_URL, data=data, headers={'Content-Type': 'application/json'})

    print(f"[{index}] Sending prompt to Ollama (Model: {MODEL_NAME})...")
    try:
        with urllib.request.urlopen(req, timeout=120) as response:
            result = json.loads(response.read().decode('utf-8'))
            
            # The model outputs a JSON string inside the 'response' field
            llm_response_text = result.get("response", "")
            
            # Try to extract JSON between { and }
            start_idx = llm_response_text.find('{')
            end_idx = llm_response_text.rfind('}')
            
            if start_idx != -1 and end_idx != -1 and end_idx > start_idx:
                try:
                    json_str = llm_response_text[start_idx:end_idx+1]
                    return json.loads(json_str)
                except json.JSONDecodeError:
                    pass
            
            # Fallback: extract bash code block via Regex
            import re
            script_match = re.search(r'```(?:bash|sh)?(.*?)```', llm_response_text, re.DOTALL | re.IGNORECASE)
            if script_match:
                print(f"[{index}] Model did not return valid JSON. Extracted raw bash block instead.")
                return {
                    "remediation_script": script_match.group(1).strip(),
                    "methodology": "Extracted via fallback regex.",
                    "risk_assessment": "Unknown, model bypassed JSON schema."
                }
                
            print(f"[{index}] Error: Model did not return valid JSON or bash block.")
            print(f"[{index}] Raw output:\n{llm_response_text}")
            return None

    except urllib.error.URLError as e:
        print(f"[{index}] Error connecting to Ollama API: {e}")
        print(f"Did you create your model? Run: ollama create {MODEL_NAME} -f Modelfile")
        sys.exit(1)
    except TimeoutError:
        print(f"[{index}] Error: Ollama API request timed out after 120 seconds. Run prompt.py again to resume.")
        return None

def main():
    prompts = parse_prompts(INPUT_FILE)
    print(f"Found {len(prompts)} prompts in {INPUT_FILE}.")
    
    if not os.path.exists(OUTPUT_DIR):
        os.makedirs(OUTPUT_DIR)
        
    for i, prompt in enumerate(prompts, 1):
        print(f"\n--- Processing Vulnerability {i}/{len(prompts)} ---")
        
        # We can optionally extract the Title from the prompt for naming the bash script
        title_line = [line for line in prompt.split('\n') if line.startswith("Title: ")]
        safe_title = "remediation"
        if title_line:
            # Create a safe filename from the rule title
            safe_title = title_line[0].replace("Title: ", "").strip()
            safe_title = "".join([c if c.isalnum() else "_" for c in safe_title]).lower()
            safe_title = safe_title[:50].strip("_") # Truncate to reasonable length
            
        # Extract the rule ID which is printed just above the Title block
        # Look for a line containing "Failed Rule #"
        rule_id = "unknown_rule"
        lines = prompt.split('\n')
        # prompt.py currently gets "prompt_text" which ONLY contains what was *below* the LLM PROMP header.
        # Since the actual prompt text doesn't explicitly state the Rule ID, we should change how prompt.py reads it.
        # BUT since we're modifying prompt.py to output the filename correctly, we can parse the Original title or prompt
        with open(INPUT_FILE, 'r') as f:
            full_content = f.read()
        rule_id_match = [line for line in full_content.split('\n') if f"Failed Rule #{i}:" in line]
        if rule_id_match:
            rule_id = rule_id_match[0].split(f"Failed Rule #{i}:")[1].strip()
            
        filename = f"{i:03d}_{rule_id}.sh"
        filepath = os.path.join(OUTPUT_DIR, filename)
        
        remediation_data = generate_remediation(prompt, i)
        
        if remediation_data and "remediation_script" in remediation_data:
            script_content = remediation_data["remediation_script"]
            methodology = remediation_data.get("methodology", "No methodology provided.")
            risk = remediation_data.get("risk_assessment", "No risk assessment provided.")
            
            with open(filepath, 'w') as f:
                f.write(script_content)
                
            # Make the generated script executable
            os.chmod(filepath, 0o755)
            
            print(f"[{i}] Success! Script saved to {filepath}")
            print(f"[{i}] Methodology: {methodology}")
            print(f"[{i}] Risk Assessment: {risk}")
        else:
            print(f"[{i}] Failed to generate script for this vulnerability.")

if __name__ == "__main__":
    main()