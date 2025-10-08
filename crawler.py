import requests
from bs4 import BeautifulSoup
from typing import List, Dict
from urllib.parse import urlparse


def crawl_urls(urls: List[str]) -> List[Dict]:
    """
    Crawl list of URLs and extract security-relevant information

    Args:
        urls: List of URLs to crawl

    Returns:
        List of crawled data dictionaries
    """
    crawled_data = []

    for url in urls:
        try:
            print(f"Crawling: {url}")

            # Send request
            response = requests.get(url, timeout=10, headers={
                'User-Agent': 'Mozilla/5.0 (Security Scanner)'
            })

            # Parse HTML
            soup = BeautifulSoup(response.content, 'html.parser')

            # Extract data
            data = {
                'url': url,
                'domain': urlparse(url).netloc,
                'status_code': response.status_code,
                'title': soup.title.string if soup.title else '',
                'headers': dict(response.headers),
                'text_content': soup.get_text()[:5000],  # First 5000 chars
                'meta_generator': None,
                'forms_count': len(soup.find_all('form')),
                'scripts_count': len(soup.find_all('script')),
            }
            print("data: ", data)
            # Extract meta generator (technology detection)
            generator = soup.find('meta', attrs={'name': 'generator'})
            if generator:
                data['meta_generator'] = generator.get('content', '')

            crawled_data.append(data)
            print(f"  Success: {data['title'][:50]}")

        except Exception as e:
            print(f"  Failed: {e}")
            crawled_data.append({
                'url': url,
                'error': str(e)
            })

    return crawled_data


if __name__ == "__main__":
    # Test
    test_urls = ["https://example.com"]
    results = crawl_urls(test_urls)

    for result in results:
        print(f"\nURL: {result.get('url')}")
        print(f"Title: {result.get('title', 'N/A')}")
        print(f"Forms: {result.get('forms_count', 0)}")