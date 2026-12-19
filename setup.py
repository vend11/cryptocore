from setuptools import find_packages, setup

setup(
    name="cryptocore",
    version="0.8.0",
    description=("CryptoCore: AES-128 file cipher, digests, MAC, "
                 "authenticated encryption GCM, Encrypt-then-MAC "
                 "and key derivation (PBKDF2, key hierarchy)"),
    packages=find_packages(where="src"),
    package_dir={"": "src"},
    python_requires=">=3.8",
    install_requires=["pycryptodome>=3.15"],
    extras_require={
        "dev": ["pytest==9.0.2", "pytest-cov==7.0.0"],
    },
    entry_points={
        "console_scripts": [
            "cryptocore=cryptocore.main:main",
        ],
    },
)