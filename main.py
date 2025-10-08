import os
from dotenv import load_dotenv
from crewai import Agent, Task, Crew, Process
from crewai.tools import tool
from search import search_company_info
from crawler import crawl_urls
from analyzer import analyze_security
from rag_query import query_cve_for_products, format_cve_results
from typing import Dict, Any
load_dotenv(".env", override=True)
import logging

# Setup logger ở đầu file
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# Define Tools
@tool("search_company")
def search_company(company_name: str) -> str:
    """Search for company information and return URLs"""
    urls = search_company_info(company_name, max_results=3)
    return str(urls)


@tool("crawl_websites")
def crawl_websites(urls: str) -> str:
    """Crawl websites and extract information"""
    import ast
    try:
        url_list = ast.literal_eval(urls)
        if not isinstance(url_list, list):
            url_list = [urls]
    except:
        url_list = [urls]

    data = crawl_urls(url_list[:2])
    return str(data)


@tool("analyze_and_query_cve")
def analyze_and_query_cve(crawled_data: Dict[str, Any]) -> str:
    """
    Analyze crawled data, extract products, and query CVE database using RAG
    This is the KEY RAG step

    Args:
        crawled_data: Dictionary containing crawled website data

    Returns:
        String containing analysis and CVE results
    """
    logger.info("=" * 60)
    logger.info("TOOL CALLED: analyze_and_query_cve")
    logger.info(f"Input type: {type(crawled_data)}")
    logger.info(f"Input keys: {crawled_data.keys() if isinstance(crawled_data, dict) else 'N/A'}")
    logger.info(f"Content preview: {str(crawled_data)[:300]}")
    logger.info("=" * 60)

    try:
        # Validate input là dict
        if not isinstance(crawled_data, dict):
            error_msg = f"Expected dict, got {type(crawled_data)}"
            logger.error(error_msg)
            return str({"error": error_msg})

        # Xử lý dict - wrap thành list để compatible với analyze_security
        # Check các format khác nhau
        if 'description' in crawled_data:
            # Agent tạo wrapper với description
            logger.info("Detected 'description' key wrapper")
            # Có thể description chứa text hoặc data
            desc_content = crawled_data.get('description', '')

            # Thử parse description nếu nó là string chứa data
            try:
                if isinstance(desc_content, str):
                    parsed_desc = json.loads(desc_content)
                    data_list = [parsed_desc] if isinstance(parsed_desc, dict) else parsed_desc
                    logger.info("✓ Parsed description as JSON")
                else:
                    data_list = [crawled_data]
                    logger.info("✓ Using description wrapper as-is")
            except:
                # Description là plain text hoặc không parse được
                data_list = [crawled_data]
                logger.info("✓ Using whole dict with description")

        elif 'url' in crawled_data or 'text_content' in crawled_data:
            # Standard crawled data format
            logger.info("Detected standard crawled data format")
            data_list = [crawled_data]

        else:
            # Generic dict
            logger.info("Using generic dict format")
            data_list = [crawled_data]

        logger.info(f"✓ Prepared data_list with {len(data_list)} item(s)")
        logger.info(
            f"✓ First item keys: {list(data_list[0].keys()) if data_list and isinstance(data_list[0], dict) else 'N/A'}")

    except Exception as e:
        error_msg = f"Data preparation error: {str(e)}"
        logger.error(error_msg, exc_info=True)
        return str({"error": error_msg})

    # Step 1: LLM Analysis
    try:
        logger.info("\n" + "=" * 60)
        logger.info("STEP 1: LLM ANALYSIS")
        logger.info("=" * 60)

        analysis_result = analyze_security(data_list)

        logger.info(f"✓ Analysis result type: {type(analysis_result)}")
        logger.info(f"✓ Analysis result preview: {str(analysis_result)[:200]}")

    except Exception as e:
        error_msg = f"LLM analysis error: {str(e)}"
        logger.error(error_msg, exc_info=True)
        return str({"error": error_msg})

    # Step 2: RAG Query
    try:
        logger.info("\n" + "=" * 60)
        logger.info("STEP 2: RAG QUERY")
        logger.info("=" * 60)

        cve_matches = query_cve_for_products(analysis_result)

        logger.info(f"✓ Found {len(cve_matches)} CVE matches")
        if cve_matches:
            logger.info(f"✓ First match preview: {str(cve_matches[0])[:200] if cve_matches else 'None'}")

    except Exception as e:
        error_msg = f"RAG query error: {str(e)}"
        logger.error(error_msg, exc_info=True)
        return str({"error": error_msg})

    # Step 3: Format results
    try:
        logger.info("\n" + "=" * 60)
        logger.info("STEP 3: FORMAT RESULTS")
        logger.info("=" * 60)

        formatted_results = format_cve_results(cve_matches)

        output = {
            'analysis': analysis_result,
            'cve_matches': formatted_results,
            'match_count': len(cve_matches)
        }

        logger.info(f"✓ Output prepared with {len(cve_matches)} matches")
        logger.info("✓ Tool execution SUCCESSFUL")
        logger.info("=" * 60 + "\n")

        return str(output)

    except Exception as e:
        error_msg = f"Result formatting error: {str(e)}"
        logger.error(error_msg, exc_info=True)
        return str({"error": error_msg})


# Define Agents
recon_agent = Agent(
    role='Company Reconnaissance Agent',
    goal='Find company website and extract raw data',
    backstory='Expert at finding and crawling company websites',
    tools=[search_company, crawl_websites],
    verbose=True,
    max_iter=1
)

security_analyst = Agent(
    role='Security Analysis Agent with RAG',
    goal='Analyze website data and find matching CVEs using RAG',
    backstory="""You are a cybersecurity expert who uses RAG (Retrieval Augmented Generation).
    You analyze websites, extract technologies, and query a CVE database to find matching vulnerabilities.""",
    tools=[analyze_and_query_cve],
    verbose=True,
    max_iter=1
)

report_writer = Agent(
    role='Sales Brief Writer',
    goal='Create sales-friendly security report',
    backstory='Expert at translating technical CVE findings into business language',
    verbose=True
)


def create_tasks(company_name: str):
    task1 = Task(
        description=f"""
        Step 1: Reconnaissance

        For company: {company_name}

        1. Use search_company tool to find official website
        2. Use crawl_websites tool to extract data
        3. Return the crawled data string

        Expected output: String containing raw crawled data
        """,
        agent=recon_agent,
        expected_output="String with crawled website data including headers and content"
    )

    task2 = Task(
        description="""
        Step 2: RAG Analysis

        Take the crawled data from previous task and:

        1. Use analyze_and_query_cve tool (this performs RAG):
           - LLM extracts technologies and versions
           - Converts to vector embeddings
           - Queries CVE vector database
           - Returns matching vulnerabilities

        2. Return the structured results with CVE matches

        This is the RAG step - DO NOT skip this tool!
        """,
        agent=security_analyst,
        expected_output="String with analysis results and matching CVEs from vector database"
    )

    task3 = Task(
        description="""
        Step 3: Sales Brief Generation

        Based on the CVE matches from previous task:

        1. Create a sales-friendly brief
        2. Explain vulnerabilities in simple language
        3. List top 3 most critical findings
        4. Recommend 2-3 security services
        5. Format as clear markdown

        Focus on business impact, not technical jargon.
        """,
        agent=report_writer,
        expected_output="Markdown formatted sales brief with findings and service recommendations"
    )

    return [task1, task2, task3]


def analyze_company_security(company_name: str) -> str:
    """
    Main orchestration function with RAG

    Args:
        company_name: Company name to analyze

    Returns:
        Sales brief report
    """

    print(f"\nAnalyzing: {company_name}")
    print("Pipeline: Search → Crawl → LLM Analysis → RAG Query → Report\n")

    try:
        tasks = create_tasks(company_name)

        crew = Crew(
            agents=[recon_agent, security_analyst, report_writer],
            tasks=tasks,
            process=Process.sequential,
            verbose=True
        )

        result = crew.kickoff()

        return str(result)

    except Exception as e:
        error_msg = f"Analysis failed: {str(e)}"
        print(error_msg)
        return error_msg


if __name__ == "__main__":
    result = analyze_company_security("Example Company")
    print("\n" + "=" * 60)
    print("FINAL REPORT")
    print("=" * 60)
    print(result)