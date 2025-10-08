from duckduckgo_search import DDGS
import requests
from bs4 import BeautifulSoup
from dotenv import load_dotenv


load_dotenv(".env", override=True)
def crawl_url(url):
    """Tải nội dung bài viết từ 1 URL."""
    headers = {"User-Agent": "Mozilla/5.0"}
    try:
        res = requests.get(url, headers=headers, timeout=10)
        res.raise_for_status()

        # soup = BeautifulSoup(res.text, "html.parser")

        # paragraphs = [p.get_text().strip() for p in soup.find_all("p")]
        text = res.text

        return text.strip()
    except Exception as e:
        print(f"⚠️ Lỗi khi crawl {url}: {e}")
        return ""

# --- 1️⃣ Tìm kiếm trên DuckDuckGo ---
query = "Politetech software"
with DDGS() as ddgs:
    results = list(ddgs.text(query, max_results=5))  # chỉ lấy kết quả đầu tiên

if not results:
    print("❌ Không tìm thấy kết quả nào.")
else:
    first = results[0]
    url = first["href"]
    print(f"🔗 URL đầu tiên: {url}")

    # --- 2️⃣ Crawl nội dung từ URL đó ---
    content = crawl_url(url)
    print("\n📄 Nội dung rút gọn:\n")
    print(content[:1000])  # in ra 1000 ký tự đầu
