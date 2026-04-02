from setuptools import setup, find_packages

setup(
    name="llm-red-team-toolkit",
    version="1.0.0",
    description="Security testing toolkit for LLM endpoints",
    author="Your Name",
    author_email="your.email@example.com",
    packages=find_packages(),
    install_requires=[
        "google-generativeai>=0.8.0",
        "groq>=0.11.0",
        "llm-guard>=0.3.14",
        "typer[all]>=0.12.0",
        "rich>=13.7.0",
        "jinja2>=3.1.4",
        "python-dotenv>=1.0.1",
        "pydantic>=2.9.0",
        "pydantic-settings>=2.5.0",
        "httpx>=0.27.0",
        "tenacity>=9.0.0",
    ],
    entry_points={
        "console_scripts": [
            "llm-red-team=cli.main:main",
        ],
    },
    python_requires=">=3.10",
)