"""LLM Guard, the open-source scanner that runs models on this server.

It is optional, and so are its models:

    catalogue.py   which scanners there are, and the exact files of their models
    store.py       where the models are on disk, and downloading them in the background
    service.py     which scanners are on, and the ones that are loaded
    vendor.py      scanning a text for the benchmark

transformers, torch and llm_guard take many seconds to load, so they are imported when
the first scanner is loaded and never when the app starts.
"""
