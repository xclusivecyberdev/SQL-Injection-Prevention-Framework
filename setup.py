from setuptools import setup, find_packages

with open("README.md", "r", encoding="utf-8") as fh:
    long_description = fh.read()

setup(
    name="sql-injection-prevention-framework",
    version="1.0.0",
    author="SQL Security Education Project",
    description="Educational framework for SQL injection vulnerabilities and prevention",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/xclusivecyberdev/SQL-Injection-Prevention-Framework",
    packages=find_packages(),
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Education",
        "Intended Audience :: Developers",
        "Topic :: Security",
        "Topic :: Education",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
    ],
    python_requires=">=3.8",
    install_requires=[
        "sqlalchemy>=2.0.0",
        "flask>=3.0.0",
        "flask-sqlalchemy>=3.0.0",
        "bleach>=6.0.0",
        "validators>=0.22.0",
        "pytest>=7.4.0",
        "sqlparse>=0.4.4",
        "click>=8.1.7",
        "rich>=13.5.0",
    ],
    entry_points={
        "console_scripts": [
            "sqli-scanner=src.testing.scanner:main",
            "sqli-challenges=src.challenges.cli:main",
            "sqli-dashboard=src.dashboard.app:main",
        ],
    },
)
