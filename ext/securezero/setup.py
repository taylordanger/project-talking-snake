from setuptools import setup, Extension

module = Extension("securezero", sources=["securezero.c"]) 

setup(
    name="securezero",
    version="0.0.1",
    description="Minimal C extension to zeroize bytearrays",
    ext_modules=[module],
)
