import os
import sqlite3
from flask import request

def view():
    name = request.args.get("name")
    os.system("ls " + name)
    db = sqlite3.connect("x.db")
    cur = db.cursor()
    cur.execute("SELECT " + name)
