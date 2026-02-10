from setuptools import setup,find_packages
setup(name="nullsec-payload-zeroclick",version="2.0.0",author="bad-antics",description="WiFi Pineapple zero-click attack research payload",packages=find_packages(where="src"),package_dir={"":"src"},python_requires=">=3.8")
