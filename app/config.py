import os
from pathlib import Path
BASE=Path(__file__).resolve().parent.parent
DB=BASE/"data"/"audit.db"
AI_KEY=os.getenv("OPENROUTER_API_KEY","")
AI_MODEL=os.getenv("OPENROUTER_MODEL","openai/gpt-oss-20b:free")
