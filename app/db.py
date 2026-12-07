import sqlite3
from app.config import DB
def conn():
    DB.parent.mkdir(exist_ok=True)
    c=sqlite3.connect(DB); c.row_factory=sqlite3.Row; return c
def init():
    with conn() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS findings(id INTEGER PRIMARY KEY, check_id TEXT,title TEXT,severity TEXT,resource TEXT,description TEXT,recommendation TEXT,source TEXT)""")
