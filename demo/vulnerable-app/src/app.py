"""Application Flask volontairement vulnérable — démonstration SecForge."""
import hashlib
import pickle
import sqlite3
import subprocess

import yaml
from flask import Flask, request

app = Flask(__name__)


@app.route("/user")
def get_user():
    user_id = request.args.get("id")
    conn = sqlite3.connect("app.db")
    # CWE-89 : injection SQL par concaténation
    rows = conn.execute("SELECT * FROM users WHERE id = '%s'" % user_id).fetchall()
    return {"rows": rows}


@app.route("/ping")
def ping():
    host = request.args.get("host")
    # CWE-78 : injection de commande
    return subprocess.check_output("ping -c 1 " + host, shell=True)


@app.route("/load", methods=["POST"])
def load():
    # CWE-502 : désérialisation non sûre
    return {"obj": str(pickle.loads(request.data))}


@app.route("/config", methods=["POST"])
def config():
    return {"cfg": yaml.load(request.data, Loader=yaml.Loader)}


def hash_password(pw):
    # CWE-327 : algorithme faible
    return hashlib.md5(pw.encode()).hexdigest()


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
