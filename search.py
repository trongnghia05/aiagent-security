from duckduckgo_search import DDGS
from typing import List


def search_company_info(company_name: str, max_results: int = 5) -> List[str]:
    """
    Search for company website and related URLs using DuckDuckGo

    Args:
        company_name: Company name to search
        max_results: Maximum number of URLs to return

    Returns:
        List of URLs
    """
    ddgs = DDGS()

    # Search query
    query = f"{company_name}"
    print("query: ", query)
    try:
        results = ddgs.text(query, max_results=max_results)
        print("results: ", results)
        # Extract URLs
        urls = [result['href'] for result in results if result.get('href')]
        urls = [urls[0]]
        print(f"Found {len(urls)} URLs for {company_name}")
        return urls

    except Exception as e:
        print(f"Search error: {e}")
        return []


if __name__ == "__main__":
    # Test
    urls = search_company_info("Microsoft Corporation")
    for url in urls:
        print(f"  - {url}")