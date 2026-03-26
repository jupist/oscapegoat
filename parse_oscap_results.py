import xml.etree.ElementTree as ET
import sys
import re
import json

def parse_oscap(xml_file):
    print(f"Parsing XCCDF results from {xml_file}...")
    try:
        tree = ET.parse(xml_file)
        root = tree.getroot()
    except Exception as e:
        print(f"Error reading XML file: {e}")
        sys.exit(1)

    # Strip XML namespaces from tags to make parsing easier and robust
    for elem in root.iter():
        if '}' in elem.tag:
            elem.tag = elem.tag.split('}', 1)[1]

    # Find all <rule-result> tags where <result> is "fail"
    failed_rule_ids = set()
    for rule_result in root.findall('.//rule-result'):
        res = rule_result.find('result')
        if res is not None and res.text.strip().lower() == 'fail':
            rule_id = rule_result.get('idref')
            if rule_id:
                failed_rule_ids.add(rule_id)

    print(f"Found {len(failed_rule_ids)} failed rules. Extracting details...")

    # Find the corresponding <Rule> definitions
    failed_rules_data = []
    for rule in root.findall('.//Rule'):
        rule_id = rule.get('id')
        if rule_id in failed_rule_ids:
            
            title_el = rule.find('title')
            desc_el = rule.find('description')
            rationale_el = rule.find('rationale')
            
            # The fix text may be in <fixtext> or <fix> depending on the SCAP iteration
            fix_el = rule.find('fixtext')
            if fix_el is None:
                fix_el = rule.find('fix')

            # We use itertext() to handle cases where there are nested HTML tags (e.g. <strong>, <code>) inside description and rationale
            title = "".join(title_el.itertext()).strip() if title_el is not None else "N/A"
            desc = "".join(desc_el.itertext()).strip() if desc_el is not None else "N/A"
            rationale = "".join(rationale_el.itertext()).strip() if rationale_el is not None else "N/A"
            fix_text = "".join(fix_el.itertext()).strip() if fix_el is not None else "N/A"

            # Clean up excessive whitespace/newlines
            desc = re.sub(r'\s+', ' ', desc)
            rationale = re.sub(r'\s+', ' ', rationale)
            fix_text = re.sub(r'\s+', ' ', fix_text)

            failed_rules_data.append({
                "rule_id": rule_id,
                "title": title,
                "description": desc,
                "rationale": rationale,
                "fix_text": fix_text
            })

    return failed_rules_data

def generate_prompts(failed_rules):
    output_filename = "oscap_prompts.txt"
    with open(output_filename, "w") as f:
        for i, rule in enumerate(failed_rules, 1):
            f.write("\n" + "="*80 + "\n")
            f.write(f"Failed Rule #{i}: {rule['rule_id']}\n")
            f.write("="*80 + "\n")
            f.write(f"Title:\n{rule['title']}\n\n")
            f.write(f"Description:\n{rule['description']}\n\n")
            f.write(f"Rationale:\n{rule['rationale']}\n\n")
            f.write(f"Fix Text:\n{rule['fix_text']}\n\n")
            
            # Generates a template LLM Prompt block
            prompt = (
                f"Please generate a Bash remediation script for the following vulnerability:\n\n"
                f"Title: {rule['title']}\n\n"
                f"Description: {rule['description']}\n\n"
                f"Rationale: {rule['rationale']}\n\n"
                f"Fix Text / Instructions: {rule['fix_text']}\n\n"
                f"Ensure the script is idempotent, properly checks for existing configurations before making changes, "
                f"and provides error handling. Use standard ubuntu/debian tools if appropriate.\n"
                f"CRITICAL: You MUST output your response strictly as a JSON object matching the exact schema provided."
            )
            f.write("-" * 40 + " LLM PROMPT " + "-" * 40 + "\n")
            f.write(prompt)
            f.write("-" * 92 + "\n")
    print(f"\nSuccessfully wrote {len(failed_rules)} prompts to {output_filename}")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python parse_oscap_results.py <path_to_cis-results.xml>")
        sys.exit(1)

    xml_file_path = sys.argv[1]
    failed_rules = parse_oscap(xml_file_path)
    
    if failed_rules:
        generate_prompts(failed_rules)
    else:
        print("No failed rules were found or could not parse the file successfully.")
