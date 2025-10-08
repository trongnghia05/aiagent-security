from typing import Dict, List
from langchain_openai import OpenAIEmbeddings
from langchain_pinecone import PineconeVectorStore
import os
from dotenv import load_dotenv

load_dotenv()

# Initialize
embeddings = OpenAIEmbeddings(model="text-embedding-3-small")
index_name = os.getenv("PINECONE_INDEX_NAME", "cve-security")

vectorstore = PineconeVectorStore(
    index_name=index_name,
    embedding=embeddings
)


def query_cve_for_products(analysis_result: Dict) -> List[Dict]:
    """
    Use RAG to query CVE database based on analyzed products

    Args:
        analysis_result: Output from analyzer.py containing:
            - description: str
            - affected_products: List[Dict]

    Returns:
        List of matching CVEs with scores
    """

    description = analysis_result.get('description', '')
    affected_products = analysis_result.get('affected_products', [])

    print("\n--- RAG Query Process ---")
    print(f"Description: {description}")
    print(f"Products to query: {len(affected_products)}")

    all_matches = []

    # Query 1: Description-based semantic search
    print("\nQuery 1: Semantic search with description")
    desc_results = vectorstore.similarity_search_with_score(
        query=description,
        k=3
    )

    for doc, score in desc_results:
        all_matches.append({
            'source': 'description_query',
            'document': doc,
            'similarity_score': score,
            'cve_id': doc.metadata.get('cve_id', 'Unknown'),
            'severity': doc.metadata.get('severity', 'Unknown'),
            'cvss_score': doc.metadata.get('cvss_score', 0)
        })
        print(f"  Found: {doc.metadata.get('cve_id')} (score: {score:.3f})")

    # Query 2: Product-specific queries
    print("\nQuery 2: Product-specific searches")
    for product in affected_products:
        vendor = product.get('vendor', '')
        product_name = product.get('product', '')
        version = product.get('version', '')

        # Build query string
        query = f"{vendor} {product_name} {version} vulnerability"

        print(f"  Querying: {query}")

        product_results = vectorstore.similarity_search_with_score(
            query=query,
            k=2,
            filter={'type': 'cve'}  # Filter for CVE documents only
        )

        for doc, score in product_results:
            all_matches.append({
                'source': 'product_query',
                'product': f"{vendor} {product_name} {version}",
                'document': doc,
                'similarity_score': score,
                'cve_id': doc.metadata.get('cve_id', 'Unknown'),
                'severity': doc.metadata.get('severity', 'Unknown'),
                'cvss_score': doc.metadata.get('cvss_score', 0)
            })
            print(f"    Found: {doc.metadata.get('cve_id')} (score: {score:.3f})")

    # Deduplicate by CVE ID
    unique_cves = {}
    for match in all_matches:
        cve_id = match['cve_id']
        if cve_id not in unique_cves:
            unique_cves[cve_id] = match
        else:
            # Keep the one with better score
            if match['similarity_score'] < unique_cves[cve_id]['similarity_score']:
                unique_cves[cve_id] = match

    # Sort by CVSS score (severity)
    sorted_matches = sorted(
        unique_cves.values(),
        key=lambda x: x['cvss_score'],
        reverse=True
    )

    print(f"\nTotal unique CVEs found: {len(sorted_matches)}")

    return sorted_matches[:5]  # Top 5


def format_cve_results(matches: List[Dict]) -> str:
    """
    Format CVE matches for LLM consumption

    Args:
        matches: List of CVE matches from query_cve_for_products

    Returns:
        Formatted string for LLM
    """

    if not matches:
        return "No matching CVEs found in database."

    formatted = "MATCHING VULNERABILITIES FOUND:\n\n"

    for i, match in enumerate(matches, 1):
        doc = match['document']
        metadata = doc.metadata

        formatted += f"{i}. {metadata.get('cve_id', 'Unknown')}\n"
        formatted += f"   Severity: {metadata.get('severity', 'Unknown')} (CVSS: {metadata.get('cvss_score', 0)})\n"
        formatted += f"   Similarity Score: {match['similarity_score']:.3f}\n"
        formatted += f"   Source: {match['source']}\n"
        formatted += f"   Content:\n{doc.page_content[:300]}...\n\n"

    return formatted


if __name__ == "__main__":
    # Test
    test_analysis = {
        "description": "Website uses PHP 7.4 with Apache 2.4.41 and WordPress 5.8",
        "affected_products": [
            {"vendor": "PHP", "product": "PHP", "version": "7.4"},
            {"vendor": "Apache", "product": "Apache HTTP Server", "version": "2.4.41"},
            {"vendor": "WordPress", "product": "WordPress", "version": "5.8"}
        ]
    }

    matches = query_cve_for_products(test_analysis)

    formatted = format_cve_results(matches)
    print("\n" + "=" * 60)
    print("FORMATTED OUTPUT FOR LLM:")
    print("=" * 60)
    print(formatted)