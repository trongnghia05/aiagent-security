import json
import os
from dotenv import load_dotenv
from pinecone import Pinecone, ServerlessSpec
from langchain.text_splitter import RecursiveCharacterTextSplitter
from langchain_openai import OpenAIEmbeddings
from langchain_pinecone import PineconeVectorStore

load_dotenv(".env", override=True)

# Initialize
pc = Pinecone(api_key=os.getenv("PINECONE_API_KEY"))
index_name = os.getenv("PINECONE_INDEX_NAME")


def setup_pinecone_index():
    """Create Pinecone index if not exists"""

    if index_name not in pc.list_indexes().names():
        print(f"Creating index: {index_name}")
        pc.create_index(
            name=index_name,
            dimension=1536,  # OpenAI embedding dimension
            metric='cosine',
            spec=ServerlessSpec(cloud='aws', region='us-east-1')
        )
        print("Index created")
    else:
        print(f"Index {index_name} already exists")


def chunk_cve_data(cve_file_path: str):
    """
    Chunk CVE data and upload to Pinecone

    Args:
        cve_file_path: Path to CVE JSON file
    """

    print(f"Loading CVE data from {cve_file_path}")

    # Load CVE data
    with open(cve_file_path, 'r') as f:
        cve_data = json.load(f)

    # Prepare documents for chunking
    documents = []

    for cve in cve_data[:100]:  # Limit to 100 for demo
        # Create document text
        text = f"""
CVE ID: {cve.get('cve_id', 'Unknown')}
Severity: {cve.get('severity', 'Unknown')}
CVSS Score: {cve.get('cvss_score', 0)}

Description:
{cve.get('description', 'No description')}

Affected Products:
{', '.join([p.get('product', '') for p in cve.get('affected_products', [])])}

CWE: {cve.get('cwe', 'Unknown')}
"""

        documents.append({
            'text': text,
            'metadata': {
                'cve_id': cve.get('cve_id', ''),
                'severity': cve.get('severity', ''),
                'cvss_score': cve.get('cvss_score', 0),
                'type': 'cve'
            }
        })

    print(f"Prepared {len(documents)} CVE documents")

    # Chunk documents
    text_splitter = RecursiveCharacterTextSplitter(
        chunk_size=500,
        chunk_overlap=50
    )

    texts = []
    metadatas = []

    for doc in documents:
        chunks = text_splitter.split_text(doc['text'])
        for chunk in chunks:
            texts.append(chunk)
            metadatas.append(doc['metadata'])

    print(f"Created {len(texts)} chunks")

    # Create embeddings and upload
    embeddings = OpenAIEmbeddings(model="text-embedding-3-small")

    print("Uploading to Pinecone...")

    PineconeVectorStore.from_texts(
        texts=texts,
        embedding=embeddings,
        metadatas=metadatas,
        index_name=index_name
    )

    print("Upload complete!")


def create_sample_cve_data():
    """Create sample CVE data for testing"""

    sample_data = [
        {
            "cve_id": "CVE-2021-44228",
            "severity": "CRITICAL",
            "cvss_score": 10.0,
            "description": "Apache Log4j2 remote code execution vulnerability. Allows attackers to execute arbitrary code.",
            "affected_products": [
                {"vendor": "Apache", "product": "Log4j", "versions": ["2.0-2.14.1"]}
            ],
            "cwe": "CWE-502: Deserialization of Untrusted Data"
        },
        {
            "cve_id": "CVE-2021-44223",
            "severity": "CRITICAL",
            "cvss_score": 9.8,
            "description": "WordPress SQL injection vulnerability allowing database access.",
            "affected_products": [
                {"vendor": "WordPress", "product": "WordPress", "versions": ["5.8", "5.8.1"]}
            ],
            "cwe": "CWE-89: SQL Injection"
        },
        {
            "cve_id": "CVE-2022-12345",
            "severity": "HIGH",
            "cvss_score": 7.5,
            "description": "PHP remote file inclusion vulnerability.",
            "affected_products": [
                {"vendor": "PHP", "product": "PHP", "versions": ["7.4", "8.0"]}
            ],
            "cwe": "CWE-98: PHP File Inclusion"
        }
    ]

    with open('sample_cve_data.json', 'w') as f:
        json.dump(sample_data, f, indent=2)

    print("Created sample_cve_data.json")
    return 'sample_cve_data.json'


if __name__ == "__main__":
    print("Setting up Pinecone Vector Database\n")

    # Step 1: Create index
    setup_pinecone_index()

    # Step 2: Create sample data (replace with real CVE data)
    cve_file = create_sample_cve_data()

    # Step 3: Chunk and upload
    chunk_cve_data(cve_file)

    print("\nSetup complete! Ready to query CVE database.")