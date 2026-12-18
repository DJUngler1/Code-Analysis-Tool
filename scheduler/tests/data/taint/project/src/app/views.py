import os
import os.path as osp
import subprocess as sp
from flask import request, Flask
from .db import query
from sqlite3 import connect as sqlconnect

app = Flask(__name__)

def handler(path: str, conn: "Connection"):
    name = request.args.get("name")
    os.system("ls " + name)
    sp.Popen(name, shell=True)
    osp.join("/tmp", name)
    db = sqlconnect("x.db")
    cur = db.cursor()
    cur.execute("SELECT " + name)
    query(name)
    eval(name)
    open(path).read()
    helper(name)

def helper(x):
    return x.strip()

def typed(req: Request, n: int = 3):
    with open(n) as fh:
        fh.read()
    self.helper(n)
    "x{}".format(n)
