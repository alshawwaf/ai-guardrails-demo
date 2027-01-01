"""python tests/fakes --guard-port 9101 --openai-port 9102 --ollama-port 9103"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from demo_servers import main  # noqa: E402

main()
