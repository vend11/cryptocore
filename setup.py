from setuptools import find_packages, setup

setup(
    name="cryptocore",
    version="0.6.0",
    description=("CryptoCore: AES-128 file cipher, digests, MAC, "
                 "authenticated encryption GCM and Encrypt-then-MAC"),
    packages=find_packages(where="src"),
    package_dir={"": "src"},
    python_requires=">=3.8",
    install_requires=["pycryptodome>=3.15"],
    entry_points={
        "console_scripts": [
            "cryptocore=cryptocore.main:main",
        ],
    },
)