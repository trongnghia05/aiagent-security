from typing import List, Dict
import json
from openai import OpenAI
import os
from dotenv import load_dotenv

load_dotenv()

client = OpenAI(api_key=os.getenv("OPENAI_API_KEY"))


def analyze_security(crawled_data: List[Dict]) -> Dict:
    """
    Analyze crawled data and extract structured format for RAG

    Args:
        crawled_data: List of crawled website data

    Returns:
        Structured analysis ready for vector query
    """

    # Prepare context for LLM
    context = ""
    for data in crawled_data:
        if data.get('error'):
            continue

        context += f"""
URL: {data.get('url')}
Title: {data.get('title', 'N/A')}
Server: {data.get('headers', {}).get('Server', 'Unknown')}
X-Powered-By: {data.get('headers', {}).get('X-Powered-By', 'Unknown')}
Generator: {data.get('meta_generator', 'Unknown')}
Forms: {data.get('forms_count', 0)}
Scripts: {data.get('scripts_count', 0)}

Content Preview:
{data.get('text_content', '')[:500]}

---
"""

    # LLM Analysis - Extract in CVE-matching format
    prompt = f"""You are a cybersecurity analyst. Analyze the website data below and extract information in a structured format that matches CVE database schema.

Website Data:
{context}

Extract and return ONLY a JSON object with this EXACT structure:
{{
    "description": "Brief description of the technologies and configuration found (e.g., 'Website uses PHP 7.4 with Apache 2.4.41 and WordPress 5.8')",
    "affected_products": [
        {{
            "vendor": "vendor_name",
            "product": "product_name",
            "version": "version_number"
        }}
    ],
    "security_concerns": [
        "concern 1",
        "concern 2"
    ]
}}

IMPORTANT:
- Extract ALL technologies with versions (PHP, Apache, WordPress, MySQL, jQuery, etc.)
- If version is unknown, use "unknown"
- Be specific and accurate
- Focus on server-side technologies and frameworks
"""

    try:
        response = client.chat.completions.create(
            model="gpt-4o-mini",
            messages=[
                {"role": "system",
                 "content": "You are a cybersecurity analyst. Return only valid JSON matching CVE schema."},
                {"role": "user", "content": prompt}
            ],
            temperature=0.1
        )

        result_text = response.choices[0].message.content

        # Extract JSON from response
        if "```json" in result_text:
            result_text = result_text.split("```json")[1].split("```")[0].strip()
        elif "```" in result_text:
            result_text = result_text.split("```")[1].split("```")[0].strip()

        result = json.loads(result_text)

        print("Security analysis complete")
        print(f"Extracted {len(result.get('affected_products', []))} products")

        return result

    except Exception as e:
        print(f"Analysis error: {e}")
        return {
            "description": "Analysis failed",
            "affected_products": [],
            "security_concerns": ["Analysis failed"]
        }


if __name__ == "__main__":
    # Test
    test_data = [{
        'url': 'https://example.com',
        'title': 'Example Site',
        'headers': {'Server': 'Apache/2.4.41', 'X-Powered-By': 'PHP/7.4'},
        'meta_generator': 'WordPress 5.8',
        'text_content': 'Welcome to our website...',
        'forms_count': 2,
        'scripts_count': 5
    }]

    result = analyze_security(test_data)
    print(json.dumps(result, indent=2))